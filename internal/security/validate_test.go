package security

import "testing"

func TestValidateDomain(t *testing.T) {
	tests := []struct {
		in      string
		wantErr bool
	}{
		{"example.com", false},
		{"sub.example.com", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"", true},
		{"bad domain", true},
		{"example.com;rm", true},
		{"-bad.com", true},
		{"example..com", true},
	}
	for _, tt := range tests {
		_, err := ValidateDomain(tt.in)
		if (err != nil) != tt.wantErr {
			t.Fatalf("ValidateDomain(%q) err=%v wantErr=%v", tt.in, err, tt.wantErr)
		}
	}
}

func TestValidatePort(t *testing.T) {
	if _, err := ValidatePort(443); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidatePort(0); err == nil {
		t.Fatal("expected error")
	}
	if _, err := ValidatePort(65536); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateGroup(t *testing.T) {
	if _, err := ValidateGroup("X25519MLKEM768"); err != nil {
		t.Fatal(err)
	}
	if _, err := ValidateGroup("bad group"); err == nil {
		t.Fatal("expected error")
	}
}

func TestValidateEngine(t *testing.T) {
	got, err := ValidateEngine("OpenSSL")
	if err != nil || got != "openssl" {
		t.Fatalf("got=%q err=%v", got, err)
	}
	if _, err := ValidateEngine("nope"); err == nil {
		t.Fatal("expected error")
	}
}
