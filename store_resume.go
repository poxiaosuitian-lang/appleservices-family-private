package appleservices

import (
	"context"
	"github.com/Laky-64/appleservices/icloud"
)

type protectedStorePersistence interface {
	LoadStoreSession(string, string) ([]byte, error)
	SaveStoreSession(string, string, []byte) error
}

// accountStoreHardware derives an isolated, stable Apple Mac MAC/GUID for this
// account from its persisted device.json identity so separate accounts never
// share the host PC's physical network interface with Apple Store services.
func (l *Login) accountStoreHardware() ([]byte, error) {
	if l == nil || l.store == nil {
		return nil, &icloud.StorageError{Stage: "purchase-store-device-identity"}
	}
	device, err := l.store.LoadDevice()
	if err != nil || device == nil {
		return nil, &icloud.StorageError{Stage: "purchase-store-device-identity"}
	}
	serial := device.SerialNumber
	if serial == "" {
		serial = l.serialNumber
	}
	_, hardware, err := icloud.DeriveAccountStoreHardware(device.Identifier, serial)
	if err != nil {
		return nil, err
	}
	return hardware, nil
}

// RestoreStorePurchaseSession uses an OS-protected, account-bound checkpoint
// only after Apple accepts a read-only subscription request. No purchase or
// redemption is replayed, and a restored file alone never means Store-ready.
func (l *Login) RestoreStorePurchaseSession(ctx context.Context) (bool, error) {
	store, ok := l.store.(protectedStorePersistence)
	if !ok || l.needsTwoFactor || l.client == nil {
		return false, nil
	}
	if l.StorePurchaseSessionReady() {
		return true, nil
	}
	if l.storeCommerce.NeedsReauthentication() {
		return false, nil
	}
	hardware, err := l.accountStoreHardware()
	if err != nil {
		return false, nil
	}
	data, err := store.LoadStoreSession(l.creds.AppleID, l.client.DSID)
	if err != nil {
		return false, nil
	}
	defer clear(data)
	session, err := icloud.RestoreFrameworkStoreWithHardware(data, l.creds.AppleID, l.client.DSID, hardware)
	if err != nil {
		return false, nil
	}
	if session.NeedsReauthentication() {
		l.storeCommerce = session
		return false, nil
	}
	if _, err := session.ReadSkillSubscription(ctx); err != nil {
		if !session.MatchesAccount(l.client.DSID) {
			l.storeCommerce = session
			if err := l.saveStorePurchaseSession(); err != nil {
				return false, &icloud.StorageError{Stage: "purchase-store-checkpoint-save"}
			}
			return false, nil
		}
		return false, err
	}
	l.storeCommerce = session
	return true, nil
}

// StorePurchaseSessionNeedsReauthentication reports an explicit rejection of
// the account's Store credentials. Absent or unreadable checkpoints return false.
func (l *Login) StorePurchaseSessionNeedsReauthentication() bool {
	return l.storeCommerce.NeedsReauthentication()
}

func (l *Login) saveStorePurchaseSession() error {
	store, ok := l.store.(protectedStorePersistence)
	if !ok {
		return nil
	}
	data, err := l.storeCommerce.PrivateCheckpoint(l.creds.AppleID, l.client.DSID)
	if err != nil {
		return err
	}
	defer clear(data)
	return store.SaveStoreSession(l.creds.AppleID, l.client.DSID, data)
}
