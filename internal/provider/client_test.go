package provider

import (
	"context"
	"fmt"
	"net/http"
	"testing"
)

func TestResolveConfigETagCompressesLongChain(t *testing.T) {
	client := newAdminClient("http://localhost", "token", http.DefaultClient)
	if err := client.lockConfigMutation(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer client.unlockConfigMutation()

	const transitions = 500
	etag := func(generation int) string {
		return fmt.Sprintf(`"dep_0123456789abcdef0123456789abcdef.%d"`, generation)
	}
	hook := func(generation int) string { return fmt.Sprintf("hook-%d", generation) }
	for generation := 1; generation <= transitions; generation++ {
		client.recordHookTransition(etag(generation), etag(generation+1), hook(generation))
	}
	head := etag(transitions + 1)
	if got := client.resolveConfigETag(etag(1)); got != head {
		t.Fatalf("resolved ETag = %s, want %s", got, head)
	}
	for generation := 1; generation <= transitions; generation++ {
		node := etag(generation)
		if got := client.configHeads[node]; got != head {
			t.Fatalf("compressed head for %s = %s, want %s", node, got, head)
		}
		want := configTransition{next: etag(generation + 1), hookName: hook(generation)}
		if got := client.configTransitions[node]; got != want {
			t.Fatalf("transition for %s = %+v, want %+v", node, got, want)
		}
	}
	if got := client.resolveHookSettingsETag(etag(1), hook(250)); got != etag(250) {
		t.Fatalf("same-hook write should stop settings proof at %s, got %s", etag(250), got)
	}
	if got := client.resolveHookSettingsETag(etag(1), "untouched"); got != head {
		t.Fatalf("other hooks' writes should advance settings proof to %s, got %s", head, got)
	}
	client.recordConfigTransition(head, etag(transitions+2))
	if got := client.resolveConfigETag(etag(250)); got != etag(transitions+2) {
		t.Fatalf("compressed path did not advance after a new transition: %s", got)
	}
}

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
