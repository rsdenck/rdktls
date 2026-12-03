package prompts

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"
)

// Prompter handles interactive confirmations.
type Prompter struct {
	In  io.Reader
	Out io.Writer
	r   *bufio.Reader
}

// New creates a Prompter.
func New(in io.Reader, out io.Writer) *Prompter {
	return &Prompter{In: in, Out: out, r: bufio.NewReader(in)}
}

// Confirm asks a y/n question. Per project policy, every answered question must
// request confirmation (y/n)? before taking effect.
func (p *Prompter) Confirm(ctx context.Context, question string, defaultYes bool) (bool, error) {
	answer, err := p.Ask(ctx, question, defaultYes)
	if err != nil {
		return false, err
	}
	confirmQ := fmt.Sprintf("Confirm answer '%s'? (y/n)", yesNo(answer))
	confirmed, err := p.askRaw(ctx, confirmQ, answer)
	if err != nil {
		return false, err
	}
	if !confirmed {
		return false, fmt.Errorf("answer not confirmed")
	}
	return answer, nil
}

// ConfirmAction asks for explicit authorization before a potentially sensitive action.
func (p *Prompter) ConfirmAction(ctx context.Context, action string, assumeYes bool) (bool, error) {
	if assumeYes {
		return true, nil
	}
	answer, err := p.askRaw(ctx, fmt.Sprintf("%s (y/n)", action), false)
	if err != nil {
		return false, err
	}
	if !answer {
		return false, nil
	}
	confirmed, err := p.askRaw(ctx, fmt.Sprintf("Confirm action '%s'? (y/n)", action), false)
	if err != nil {
		return false, err
	}
	return confirmed, nil
}

// Ask asks a y/n question and returns the answer.
func (p *Prompter) Ask(ctx context.Context, question string, defaultYes bool) (bool, error) {
	return p.askRaw(ctx, question, defaultYes)
}

func (p *Prompter) askRaw(ctx context.Context, question string, defaultYes bool) (bool, error) {
	def := "n"
	if defaultYes {
		def = "y"
	}
	fmt.Fprintf(p.Out, "%s [%s]: ", question, def)
	lineCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		if p.r == nil {
			p.r = bufio.NewReader(p.In)
		}
		line, err := p.r.ReadString('\n')
		if err != nil && len(line) == 0 {
			errCh <- err
			return
		}
		lineCh <- line
	}()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case err := <-errCh:
		return false, err
	case line := <-lineCh:
		v := strings.ToLower(strings.TrimSpace(line))
		if v == "" {
			return defaultYes, nil
		}
		switch v {
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		default:
			return false, fmt.Errorf("invalid answer %q, expected y or n", strings.TrimSpace(line))
		}
	}
}

func yesNo(v bool) string {
	if v {
		return "y"
	}
	return "n"
}
