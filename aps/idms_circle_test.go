package aps

import "testing"

func TestCirclePayloadIsPreserved(t *testing.T) {
	event, err := ParseEvent([]byte(`{"cmd":700,"adsid":"test","txnid":"signin","atxnid":"circle","step":1,"pake":"DER","idmsdata":"opaque","ec":0,"aps":{"alert":{"title":"test"}}}`))
	if err != nil || event.CircleTransactionID != "circle" || event.CircleStep != 1 || event.PAKE != "DER" || event.IDMSData != "opaque" || event.ErrorCode == nil || *event.ErrorCode != 0 {
		t.Fatal("Circle protocol metadata lost")
	}
}

func TestUnlockAccountPayloadIsParsed(t *testing.T) {
	raw := []byte(`{"adsid":"test-adsid","akdata":{"lat":1,"lng":2},"aps":{"alert":{"albtn":"Don't Allow","body":"Use this Mac to unlock your Apple ID account.","defbtn":"Allow","title":"Unlock Apple ID"}},"cmd":310,"txnid":"unlock-txn-1"}`)
	event, err := ParseEvent(raw)
	if err != nil || event.Unsupported || event.Command != UnlockAccountCommand || event.AccountID != "test-adsid" || event.TransactionID != "unlock-txn-1" {
		t.Fatalf("unlock push not parsed: event=%+v err=%v", event, err)
	}
	if _, err := ParseEvent([]byte(`{"cmd":310,"adsid":"test-adsid"}`)); err == nil {
		t.Fatal("unlock push without txnid was accepted")
	}
}
