package detection

import (
	"reflect"
	"testing"
)

// The tags are what the engines write; the techniques are what the analyst
// reads. Both Sigma spellings must end in the same normalized list.
func TestExtractMitreTechniques(t *testing.T) {
	tests := []struct {
		name string
		tags []string
		want []string
	}{
		{
			name: "sigma hyphenated tactic plus technique",
			tags: []string{"attack.initial-access", "attack.t1566"},
			want: []string{"T1566 - Phishing"},
		},
		{
			name: "underscore tactic separator is ignored, technique kept",
			tags: []string{"attack.command_and_control", "attack.t1071.004"},
			want: []string{"T1071.004 - DNS"},
		},
		{
			name: "duplicates collapse",
			tags: []string{"attack.t1486", "impact", "attack.t1486"},
			want: []string{"T1486 - Data Encrypted for Impact"},
		},
		{
			name: "unknown technique keeps its id",
			tags: []string{"attack.t9999.001"},
			want: []string{"T9999.001"},
		},
		{
			name: "tags that merely start with attack.t are not techniques",
			tags: []string{"attack.tools", "attack.not-a-technique", "attack.tfoo", "attack.t1234x"},
			want: nil,
		},
		{
			name: "malformed sub-technique is not a technique",
			tags: []string{"attack.t1059.1", "attack.t1059.0011"},
			want: nil,
		},
		{
			name: "sorted by id regardless of input order",
			tags: []string{"attack.t1490", "attack.t1485"},
			want: []string{"T1485 - Data Destruction", "T1490 - Inhibit System Recovery"},
		},
		{
			name: "no mitre tags",
			tags: []string{"yara", "malware", "canary"},
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExtractMitreTechniques(tt.tags); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("ExtractMitreTechniques(%v) = %v, want %v", tt.tags, got, tt.want)
			}
		})
	}
}

// The tag comparison is case-insensitive: a rule author writing
// "attack.T1574.001" gets the same label as one writing lowercase.
func TestExtractMitreTechniques_IsCaseInsensitive(t *testing.T) {
	got := ExtractMitreTechniques([]string{"attack.T1574.001"})
	if len(got) != 1 || got[0] != "T1574.001 - DLL Search Order Hijacking" {
		t.Fatalf("got %v", got)
	}
}

func TestMitreTactics(t *testing.T) {
	got := MitreTactics([]string{
		"attack.command_and_control", "attack.defense-evasion",
		"attack.t1112", "country:es", "canary",
	})
	want := []string{"command-and-control", "defense-evasion"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("MitreTactics = %v, want %v", got, want)
	}
}
