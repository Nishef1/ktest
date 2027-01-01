package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/Nishef1/ktest/internal/egresscheck"
	"github.com/Nishef1/ktest/mobilebridge"
)

const (
	ikev2Entry        = "KTest IKEv2"
	ikev2DialBudget   = 50 * time.Second
	rasConnected      = 0x2000
	rasPolicyMismatch = 13868
	rasDialParamsSize = 2120
	rasConnStatusSize = 608
	rasEntryOffset    = 4
	rasUserOffset     = 1034
	rasPasswordOffset = 1548
	rasStatusOffset   = 4
	rasUserLimit      = 256
	rasPasswordLimit  = 256
	hiddenWindow      = 0x08000000
	addIKEv2Script    = `$ErrorActionPreference='Stop'; Get-VpnConnection -Name $env:KTEST_VPN -ErrorAction SilentlyContinue | Remove-VpnConnection -Force; Add-VpnConnection -Name $env:KTEST_VPN -ServerAddress $env:KTEST_VPN_HOST -TunnelType Ikev2 -AuthenticationMethod Eap -EncryptionLevel Required -Force | Out-Null`
	strongIKEv2Script = `$ErrorActionPreference='Stop'; Set-VpnConnectionIPsecConfiguration -ConnectionName $env:KTEST_VPN -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 -PfsGroup None -DHGroup Group14 -Force`
	removeIKEv2Script = `Get-VpnConnection -Name $env:KTEST_VPN -ErrorAction SilentlyContinue | Remove-VpnConnection -Force`
)

var (
	rasapi           = windows.NewLazySystemDLL("rasapi32.dll")
	rasDial          = rasapi.NewProc("RasDialW")
	rasHangUp        = rasapi.NewProc("RasHangUpW")
	rasConnectStatus = rasapi.NewProc("RasGetConnectStatusW")
	rasErrorString   = rasapi.NewProc("RasGetErrorStringW")
)

type rasError uint32

func (e rasError) Error() string {
	text := ""
	if e >= 13800 && e <= 13900 {
		text = syscall.Errno(e).Error()
	} else {
		var buffer [512]uint16
		if code, _, _ := rasErrorString.Call(uintptr(e), uintptr(unsafe.Pointer(&buffer[0])), uintptr(len(buffer))); code == 0 {
			text = windows.UTF16ToString(buffer[:])
		}
	}
	if text == "" {
		return fmt.Sprintf("Windows VPN error %d", uint32(e))
	}
	return fmt.Sprintf("%s (Windows VPN error %d)", strings.TrimSpace(text), uint32(e))
}

func putUTF16(buffer []byte, offset, limit int, text string) error {
	encoded, err := windows.UTF16FromString(text)
	if err != nil {
		return err
	}
	if len(encoded) > limit+1 {
		return errors.New("the user name or password is longer than Windows allows")
	}
	for i, unit := range encoded {
		buffer[offset+2*i], buffer[offset+2*i+1] = byte(unit), byte(unit>>8)
	}
	return nil
}

func rasParams(entry, user, password string) (*[rasDialParamsSize]byte, error) {
	params := new([rasDialParamsSize]byte)
	*(*uint32)(unsafe.Pointer(&params[0])) = rasDialParamsSize
	return params, errors.Join(putUTF16(params[:], rasEntryOffset, rasUserLimit, entry), putUTF16(params[:], rasUserOffset, rasUserLimit, user),
		putUTF16(params[:], rasPasswordOffset, rasPasswordLimit, password))
}

func dialRAS(ctx context.Context, entry, user, password string) (windows.Handle, error) {
	params, err := rasParams(entry, user, password)
	if err != nil {
		return 0, err
	}
	handle := new(windows.Handle)
	code, _, _ := rasDial.Call(0, 0, uintptr(unsafe.Pointer(params)), 0xFFFFFFFF, ikev2Notifier, uintptr(unsafe.Pointer(handle)))
	clear(params[:])
	if code != 0 {
		hangUpRAS(*handle)
		return 0, rasError(code)
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := rasState(*handle)
		if err == nil && state == rasConnected {
			return *handle, nil
		}
		if err == nil {
			select {
			case <-ctx.Done():
				err = errors.New("the server did not answer in time")
			case <-ticker.C:
				continue
			}
		}
		hangUpRAS(*handle)
		return 0, err
	}
}

var ikev2Notifier = windows.NewCallback(func(message, state, code uintptr) uintptr { return 0 })

func rasState(handle windows.Handle) (uint32, error) {
	return rasStateSized(handle, rasConnStatusSize)
}

func rasStateSized(handle windows.Handle, size uint32) (uint32, error) {
	var status [2 * rasConnStatusSize]byte
	*(*uint32)(unsafe.Pointer(&status[0])) = size
	if code, _, _ := rasConnectStatus.Call(uintptr(handle), uintptr(unsafe.Pointer(&status[0]))); code != 0 {
		return 0, rasError(code)
	}
	if code := *(*uint32)(unsafe.Pointer(&status[8])); code != 0 {
		return 0, rasError(code)
	}
	return *(*uint32)(unsafe.Pointer(&status[rasStatusOffset])), nil
}

func hangUpRAS(handle windows.Handle) {
	if handle == 0 {
		return
	}
	_, _, _ = rasHangUp.Call(uintptr(handle))
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
		if _, err := rasState(handle); err != nil {
			return
		}
	}
}

func vpnScript(ctx context.Context, script, host string) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	command.Env = append(os.Environ(), "KTEST_VPN="+ikev2Entry, "KTEST_VPN_HOST="+host)
	command.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: hiddenWindow}
	output, err := command.CombinedOutput()
	if err != nil {
		line, _, _ := strings.Cut(strings.TrimSpace(string(output)), "\n")
		return fmt.Errorf("Windows refused the VPN connection: %s: %w", strings.TrimSpace(line), err)
	}
	return nil
}

func ikev2Unsupported(profile mobilebridge.DesktopIKEv2) error {
	switch {
	case profile.Shared != "":
		return errors.New("the VPN built into Windows cannot use a shared key with IKEv2; this server works on the phone, or needs a user name and password here")
	case profile.Certificate != "":
		return errors.New("this server has its own certificate authority; Windows only accepts it after you add that certificate to the computer's trusted roots yourself")
	case profile.User == "":
		return errors.New("this server has no user name")
	}
	return nil
}

func ikev2Session(ctx context.Context, profile mobilebridge.DesktopIKEv2, o connectOptions, t *term) int {
	if err := ikev2Unsupported(profile); err != nil {
		t.Line(toneFail, "%v", err)
		return 1
	}
	t.Note("IKEv2 uses the VPN built into Windows and covers the whole PC. KTest's proxy ports, chains and Anti-DPI do not apply to it.")
	if err := vpnScript(ctx, addIKEv2Script, profile.Host); err != nil {
		t.Line(toneFail, "%v", err)
		return 1
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := vpnScript(cleanup, removeIKEv2Script, ""); err != nil {
			t.Line(toneWarn, "The entry %q could not be removed from Windows VPN settings: %v", ikev2Entry, err)
		}
	}()
	strong := false
	for delay := serverRetryMin; ctx.Err() == nil; delay = min(delay*2, serverRetryMax) {
		step := t.Progress("Connecting to "+profile.Name, 1)
		attempt, cancel := context.WithTimeout(ctx, ikev2DialBudget)
		handle, err := dialRAS(attempt, ikev2Entry, profile.User, profile.Password)
		cancel()
		if ctx.Err() != nil {
			hangUpRAS(handle)
			return 0
		}
		if err != nil {
			step.Finish(toneFail, err.Error())
			if errors.Is(err, rasError(rasPolicyMismatch)) && !strong {
				strong = true
				if err := vpnScript(ctx, strongIKEv2Script, ""); err == nil {
					t.Note("The server wants stronger encryption; trying again with AES-256.")
					continue
				}
			}
			if errors.Is(err, rasError(691)) {
				t.Line(toneFail, "The server refused the user name or password.")
				return 1
			}
			t.Note("Trying again in %s", delay)
			select {
			case <-ctx.Done():
				return 0
			case <-time.After(delay):
			}
			continue
		}
		step.Finish(toneOK, "connected")
		delay = serverRetryMin
		lines := []string{"Status   " + t.Green("Connected through "+profile.Name), "Use      " + t.Green("Whole PC") + " (Windows VPN) · apps need no setup"}
		if ip, country, err := egresscheck.ProbeExitLocation(ctx, ""); err == nil {
			lines = append(lines, "Exit     "+ip+" ("+country+")")
		} else {
			lines = append(lines, "Exit     "+t.Yellow("the VPN is up but no website answered yet"))
		}
		t.Box("CONNECTED", toneOK, append(lines, "Stop     "+o.stopHint))
		t.SetTitle("ktest · connected")
		err = watchRAS(ctx, handle)
		hangUpRAS(handle)
		t.SetTitle("ktest")
		if ctx.Err() != nil {
			return 0
		}
		t.Line(toneWarn, "The VPN disconnected: %v. This PC is on its normal connection while KTest reconnects.", err)
	}
	return 0
}

func watchRAS(ctx context.Context, handle windows.Handle) error {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			state, err := rasState(handle)
			if err != nil {
				return err
			}
			if state != rasConnected {
				return errors.New("the connection closed")
			}
		}
	}
}
