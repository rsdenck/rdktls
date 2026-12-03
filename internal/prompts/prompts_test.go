package prompts

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

func TestConfirmActionYes(t *testing.T) {
	in := strings.NewReader("y\ny\n")
	out := &bytes.Buffer{}
	p := New(in, out)
	ok, err := p.ConfirmAction(context.Background(), "Do thing", false)
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("expected ok")
	}
}

func TestConfirmActionNo(t *testing.T) {
	in := strings.NewReader("n\n")
	out := &bytes.Buffer{}
	p := New(in, out)
	ok, err := p.ConfirmAction(context.Background(), "Do thing", false)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected not ok")
	}
}
