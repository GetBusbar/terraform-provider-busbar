package provider

import (
	"context"
	"net/http"
	"testing"
)

func TestResolveConfigETagCompressesVerifiedTransitions(t *testing.T) {
	client := newAdminClient("http://localhost", "token", http.DefaultClient)
	if err := client.lockConfigMutation(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.unlockConfigMutation()

	client.recordConfigTransition(hookGeneration7, hookGeneration9)
	if got := client.resolveConfigETag(hookGeneration7); got != hookGeneration7 {
		t.Fatalf("unverified generation jump resolved to %q", got)
	}
	client.recordConfigTransition(hookGeneration7, hookGeneration8)
	client.recordConfigTransition(hookGeneration8, hookGeneration9)
	client.recordConfigTransition(hookGeneration9, hookGeneration10)

	if got := client.resolveConfigETag(hookGeneration7); got != hookGeneration10 {
		t.Fatalf("resolved ETag = %q, want %q", got, hookGeneration10)
	}
	for _, version := range []string{hookGeneration7, hookGeneration8, hookGeneration9} {
		if got := client.configTransitions[version]; got != hookGeneration10 {
			t.Errorf("transition from %q points to %q, want %q", version, got, hookGeneration10)
		}
	}
	if got := client.configTransitions[hookGeneration10]; got != "" {
		t.Errorf("terminal ETag acquired an outgoing transition to %q", got)
	}
}
