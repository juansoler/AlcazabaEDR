package common

import "testing"

func TestFileDropMetadataRoundTripAndMicrosoftSigner(t *testing.T) {
	in := FileDropMetadata{
		CreatorImage:  `C:\Windows\System32\svchost.exe`,
		CreatorPID:    1468,
		SigChecked:    true,
		SignedValid:   true,
		CatalogSigned: true,
		Signer:        "Microsoft Corporation",
		ProductName:   "Microsoft Windows Operating System",
		FileVersion:   "10.0.26100.10248",
	}
	encoded, err := EncodeFileDropMetadata(in)
	if err != nil {
		t.Fatalf("EncodeFileDropMetadata: %v", err)
	}
	got, ok := DecodeFileDropMetadata(encoded)
	if !ok || got == nil {
		t.Fatalf("DecodeFileDropMetadata failed for %q", encoded)
	}
	if *got != in {
		t.Fatalf("round-trip mismatch: got %+v want %+v", *got, in)
	}
	if _, ok := DecodeFileDropMetadata("fim:created|high|abc"); ok {
		t.Fatal("non-drop prefix must not decode")
	}

	if !IsMicrosoftSigner("Microsoft Corporation") || !IsMicrosoftSigner("Microsoft Windows (Catalog)") {
		t.Fatal("expected authentic Microsoft signers to return true")
	}
	if IsMicrosoftSigner("") || IsMicrosoftSigner("Microsoft Corporation (self-signed)") || IsMicrosoftSigner("Evil Corp") {
		t.Fatal("expected non-Microsoft or self-signed signers to return false")
	}
}
