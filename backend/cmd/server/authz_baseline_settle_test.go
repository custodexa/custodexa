package main

import (
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/custodexa/backend/internal/modules/audit"
)

// Background work the product starts as a side effect of a request must be
// finished before a scenario's effects are captured; otherwise the capture
// depends on scheduling. Instead of sleeping, the harness looks for the
// goroutines that carry that work: a goroutine exists from the moment it is
// spawned, so "no such goroutine" means the work has been handed over and
// completed. The wait is bounded and a timeout fails the test with the
// offending stacks.

// baselineBackgroundMarkers function names whose presence in any goroutine
// stack (running, or still to be scheduled: "created by ...") means work the
// request started is in flight.
var baselineBackgroundMarkers = []string{
	// audit-failure notices written or sent directly in the background (retries included)
	"(*AlertNotifier).EnqueueAuditFailureNotice",
	// events of the sealed period replayed into the audit trail after unseal
	"startSealJournalReplay",
}

// seedingBackgroundMarkers adds the work the seeding steps themselves start. It is kept apart from
// baselineBackgroundMarkers because scenarios are captured with their own settle rules.
var seedingBackgroundMarkers = append([]string{
	// the credential rotation advanced after the request that starts it has returned
	"(*CredentialHandler).runRotationAsync",
}, baselineBackgroundMarkers...)

// baselineSettleTimeout upper bound for background work to finish.
const baselineSettleTimeout = 60 * time.Second

// inflightBackground returns the stacks of goroutines matching a marker.
func inflightBackground() []string { return inflightGoroutines(baselineBackgroundMarkers) }

func inflightGoroutines(markers []string) []string {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, len(buf)*2)
	}
	var hits []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		for _, m := range markers {
			if strings.Contains(g, m) {
				hits = append(hits, g)
				break
			}
		}
	}
	return hits
}

// pendingNotifications counts notifier background work not yet finished: audit-failure
// notices still being written or sent directly. The notifier counts them explicitly so
// the wait does not depend on the goroutine having been scheduled yet.
func pendingNotifications() int64 {
	if n := audit.GetAlertNotifier(); n != nil {
		return n.BackgroundInFlight()
	}
	return 0
}

// awaitBackground blocks until no background work is in flight, or fails the
// test after baselineSettleTimeout.
func awaitBackground(t testing.TB) {
	t.Helper()
	awaitBackgroundWith(t, baselineSettleTimeout, pendingNotifications)
}

// awaitSeedingWork blocks until the background work of a seeding step is done, or fails the test
// after baselineSettleTimeout.
func awaitSeedingWork(t testing.TB) {
	t.Helper()
	awaitGoroutines(t, baselineSettleTimeout, pendingNotifications, seedingBackgroundMarkers)
}

// awaitBackgroundWith is awaitBackground with an injectable queue counter
// and deadline: work is in flight while the counter is positive or a marked
// goroutine exists.
func awaitBackgroundWith(t testing.TB, timeout time.Duration, pending func() int64) {
	t.Helper()
	awaitGoroutines(t, timeout, pending, baselineBackgroundMarkers)
}

func awaitGoroutines(t testing.TB, timeout time.Duration, pending func() int64, markers []string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for {
		hits := inflightGoroutines(markers)
		p := pending()
		if len(hits) == 0 && p == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("background work still in flight after %s (%d queued notifications, %d goroutines):\n%s",
				timeout, p, len(hits), strings.Join(hits, "\n\n"))
		}
		time.Sleep(5 * time.Millisecond)
	}
}
