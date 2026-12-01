package sqlite_test

import (
	"errors"
	"slices"
	"testing"
	"time"

	messagingsqlite "github.com/greenpau/go-authcrunch-sqlite/messaging"
	"github.com/greenpau/go-authcrunch/pkg/messaging"
)

func TestSQLiteMessagingDeliveryBorrowsAndAcknowledgesOutbox(t *testing.T) {
	module := sqliteMessagingTestConfig(t)
	module.Delivery = "smtp-local"
	if module.DeliveryProviderName() != "smtp-local" {
		t.Fatal("delivery provider binding changed")
	}
	var typedNil *messagingsqlite.Outbox
	if queue, err := module.NewMessagingDelivery(typedNil); queue != nil || !errors.Is(err, messagingsqlite.ErrUnavailable) {
		t.Fatal("typed nil provider created a delivery queue", err)
	}
	opened, err := module.NewMessagingProvider(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	outbox := opened.(*messagingsqlite.Outbox)
	t.Cleanup(func() { _ = outbox.Close() })
	queue, err := module.NewMessagingDelivery(opened)
	if err != nil {
		t.Fatal(err)
	}
	if delivery, err := queue.ClaimDelivery(t.Context()); delivery != nil || err != nil {
		t.Fatal("empty queue did not return a nil delivery", err)
	}
	input := &messaging.SendInput{Subject: "Enrollment", Body: "Synthetic test notification", Recipients: []string{"user@example.test"}}
	if err := outbox.SendContext(t.Context(), input); err != nil {
		t.Fatal(err)
	}
	message, err := queue.ClaimDelivery(t.Context())
	if err != nil || message == nil {
		t.Fatal("Caddy delivery did not claim the durable outbox row", err)
	}
	if message.Subject != input.Subject || message.Body != input.Body || !slices.Equal(message.Recipients, input.Recipients) || !message.LeaseExpires.After(time.Now()) {
		t.Fatal("delivery changed the queued payload or lease")
	}
	if err := message.Acknowledge(t.Context()); err != nil {
		t.Fatal(err)
	}
	if delivery, err := queue.ClaimDelivery(t.Context()); delivery != nil || err != nil {
		t.Fatal("acknowledgement left the message available for redelivery", err)
	}
	if err := outbox.Close(); err != nil {
		t.Fatal(err)
	}
	if delivery, err := queue.ClaimDelivery(t.Context()); delivery != nil || !errors.Is(err, messagingsqlite.ErrUnavailable) {
		t.Fatal("closed outbox did not make its borrowed delivery unavailable", err)
	}
}
