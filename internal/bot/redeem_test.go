package bot

import "testing"

func TestExtractCode(t *testing.T) {
	if got := ExtractCode("  ab12cd "); got != "" {
		t.Fatalf("lowercase mixed junk should not match after upper if invalid charset, got %q", got)
	}
	if got := ExtractCode("验证码：8K2X9P"); got != "8K2X9P" {
		t.Fatalf("got %q", got)
	}
	if got := ExtractCode("see 234567 then 8K2X9P"); got != "8K2X9P" {
		t.Fatalf("last code wins, got %q", got)
	}
	if got := ExtractCode("hello"); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestReplay(t *testing.T) {
	if !remember("telegram", "evt-1") {
		t.Fatal("first sighting must pass")
	}
	if remember("telegram", "evt-1") {
		t.Fatal("replay must be rejected")
	}
	if !remember("qq_official", "evt-1") {
		t.Fatal("same id on another provider is a different event")
	}
}
