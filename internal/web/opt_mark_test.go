package web

import (
	"net/http"
	"testing"
)

// Review of 9189d1a: the mark now follows ft_linked alone. An account with the link but no
// "login" claim is shown by its preferred_username, which the user chose at the Clubroom,
// and that name is now unmarked, as if it were a 42 login. Before this commit it was marked
// (the mark followed "login absent"). isMaintainer needs both: the claim and the link.
func TestOptLinkedWithoutLoginClaimIsMarked(t *testing.T) {
	r := newRig(t, map[string]any{"preferred_username": "rucosta", "ft_linked": true, "status": "active"})
	if _, code := signIn(t, r); code != http.StatusOK {
		t.Fatalf("sign-in: %d", code)
	}
	rows, err := r.db.ListUsers("rucosta", 10, 0)
	if err != nil || len(rows) != 1 {
		t.Fatalf("stored: %+v %v", rows, err)
	}
	if got := userJSON(rows[0].User)["login"]; got != "rucosta (Clubroom name)" {
		t.Errorf("a preferred_username on a linked account with no login claim is shown as %q, unmarked", got)
	}
}
