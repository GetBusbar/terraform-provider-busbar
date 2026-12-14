package provider

import (
	"context"
	"net/http"
	"testing"
)

func TestResolveConfigETagPreservesHookSettingsProof(t *testing.T) {
	client := newAdminClient("http://localhost", "token", http.DefaultClient)
	if err := client.lockConfigMutation(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.unlockConfigMutation()

	client.recordConfigTransition(hookGeneration7, hookGeneration9)
	if got := client.resolveConfigETag(hookGeneration7); got != hookGeneration7 {
		t.Fatalf("unverified generation jump resolved to %q", got)
	}
	client.recordHookTransition(hookGeneration7, hookGeneration8, "first")
	client.recordHookTransition(hookGeneration8, hookGeneration9, "second")
	client.recordHookTransition(hookGeneration9, hookGeneration10, "third")

	if got := client.resolveConfigETag(hookGeneration7); got != hookGeneration10 {
		t.Fatalf("resolved ETag = %q, want %q", got, hookGeneration10)
	}
	for hook, want := range map[string]string{
		"first": hookGeneration7, "second": hookGeneration8, "third": hookGeneration9, "fourth": hookGeneration10,
	} {
		if got := client.resolveHookSettingsETag(hookGeneration7, hook); got != want {
			t.Errorf("settings proof for %s resolved to %s, want %s", hook, got, want)
		}
	}
}
