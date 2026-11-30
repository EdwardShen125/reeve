//go:build windows

package secrets

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// credKeychain is the Credential Manager through the advapi32 credential
// functions (x/sys/windows carries no wrapper for them, so the four procs
// and the CREDENTIAL layout are declared here; no cgo): one generic
// credential per value, TargetName reeve/<digest>, the blob the UTF-8
// value. The name is in no attribute, and the Credential Manager keeps the
// blob under the user's DPAPI key, so a copy of the data root has nothing.
//
// A generic credential's blob is at most 5*512 bytes; a larger value is
// declined before the call and goes to the sealed files under auto.
type credKeychain struct{}

const (
	// credPrefix leads every item's TargetName.
	credPrefix = "reeve/"
	// credMaxBlob is CRED_MAX_CREDENTIAL_BLOB_SIZE for a generic credential.
	credMaxBlob = 5 * 512
	// credTypeGeneric is CRED_TYPE_GENERIC: the blob is opaque to Windows.
	credTypeGeneric = 1
	// credPersistLocalMachine is CRED_PERSIST_LOCAL_MACHINE: this user's
	// credential, kept across logons on this machine.
	credPersistLocalMachine = 2
)

var (
	advapi32        = windows.NewLazySystemDLL("advapi32.dll")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

// credential is wincred.h's CREDENTIALW.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// platformKeychain is the Credential Manager of this logon session.
func platformKeychain() (keychain, error) {
	kc := &credKeychain{}
	return kc, kc.probe()
}

// probe reads an item nothing can hold: not found means the Credential
// Manager answered; any other failure (a service with no logon session)
// is the platform without one.
func (k *credKeychain) probe() error {
	_, err := k.Get(digest("", ""))
	if err == nil || errors.Is(err, ErrNoSuchSecret) {
		return nil
	}
	return err
}

// Accepts: the blob limit.
func (k *credKeychain) Accepts(v string) error {
	if len(v) > credMaxBlob {
		return declined(len(v), credMaxBlob, "bytes")
	}
	return nil
}

// credTarget is the TargetName of a digest.
func credTarget(d string) string { return credPrefix + d }

// Get is CredReadW; not found is ErrNoSuchSecret.
func (k *credKeychain) Get(d string) (string, error) {
	target, err := windows.UTF16PtrFromString(credTarget(d))
	if err != nil {
		return "", &unavailableError{digest: d, err: err}
	}
	var cred *credential
	if err := credCall(procCredReadW, d, "CredReadW", uintptr(unsafe.Pointer(target)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred))); err != nil {
		return "", err
	}
	defer func() { _, _, _ = procCredFree.Call(uintptr(unsafe.Pointer(cred))) }()
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", fmt.Errorf("keychain item %s: %w: it holds no value", d, ErrKeychainMismatch)
	}
	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize) // #nosec G103 -- the blob the API allocated, read for the length it reported.
	return string(blob), nil
}

// Put is CredWriteW, replacing what was there.
func (k *credKeychain) Put(d, v string) error {
	target, err := windows.UTF16PtrFromString(credTarget(d))
	if err != nil {
		return &unavailableError{digest: d, err: err}
	}
	blob := []byte(v)
	c := &credential{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(blob)),
		Persist:            credPersistLocalMachine,
	}
	if len(blob) > 0 {
		c.CredentialBlob = &blob[0]
	}
	return credCall(procCredWriteW, d, "CredWriteW", uintptr(unsafe.Pointer(c)), 0)
}

// Remove is CredDeleteW; not found is ErrNoSuchSecret.
func (k *credKeychain) Remove(d string) error {
	target, err := windows.UTF16PtrFromString(credTarget(d))
	if err != nil {
		return &unavailableError{digest: d, err: err}
	}
	return credCall(procCredDeleteW, d, "CredDeleteW", uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
}

// credCall runs one credential function: a zero result is the failure,
// with the errno it left; not found is ErrNoSuchSecret.
func credCall(proc *windows.LazyProc, d, name string, args ...uintptr) error {
	r, _, errno := proc.Call(args...)
	if r != 0 {
		return nil
	}
	if errno == windows.ERROR_NOT_FOUND {
		return ErrNoSuchSecret
	}
	return &unavailableError{digest: d, err: fmt.Errorf("%s: %w", name, errno)}
}

var _ keychain = (*credKeychain)(nil)
