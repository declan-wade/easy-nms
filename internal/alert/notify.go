package alert

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"time"

	"github.com/containrrr/shoutrrr"

	"github.com/declan-wade/easy-nms/internal/secret"
	"github.com/declan-wade/easy-nms/internal/store"
)

// Notifier sends messages through Shoutrrr URLs stored (sealed) on channels.
type Notifier struct {
	st  *store.Store
	box *secret.Box
	log *slog.Logger
	// send is swappable for tests.
	send func(url, msg string) error
}

func NewNotifier(st *store.Store, box *secret.Box, log *slog.Logger) *Notifier {
	return &Notifier{st: st, box: box, log: log, send: shoutrrr.Send}
}

// ServiceOf returns the scheme of a Shoutrrr URL, which is safe to display.
func ServiceOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Scheme
}

// Validate checks a Shoutrrr URL can be parsed by Shoutrrr without sending anything.
func Validate(raw string) error {
	if _, err := shoutrrr.CreateSender(raw); err != nil {
		return fmt.Errorf("invalid notification URL: %w", err)
	}
	return nil
}

// SendTo sends msg to one channel synchronously (used by the "send test" button).
func (n *Notifier) SendTo(ctx context.Context, ch *store.Channel, msg string) error {
	raw, err := n.box.Open(ch.URLEnc)
	if err != nil {
		return err
	}
	return n.send(raw, msg)
}

// Dispatch sends msg to each enabled channel in the background, retrying with backoff.
func (n *Notifier) Dispatch(channelIDs []int64, msg string) {
	for _, id := range channelIDs {
		go func(id int64) {
			ctx := context.Background()
			ch, err := n.st.GetChannel(ctx, id)
			if err != nil || !ch.Enabled {
				return
			}
			raw, err := n.box.Open(ch.URLEnc)
			if err != nil {
				n.log.Error("notification channel secret unreadable", "channel", ch.Name, "err", err)
				return
			}
			delay := 5 * time.Second
			for attempt := 1; attempt <= 4; attempt++ {
				if err = n.send(raw, msg); err == nil {
					return
				}
				n.log.Warn("notification failed", "channel", ch.Name, "attempt", attempt, "err", err)
				time.Sleep(delay)
				delay *= 3
			}
			n.st.AddEvent(ctx, &store.Event{Kind: "alert", Severity: "warning", Message: fmt.Sprintf("Notification to %q failed after retries: %v", ch.Name, err)})
		}(id)
	}
}
