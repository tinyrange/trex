package lab

import "testing"

func TestVMSMemberVoteChangesAndPartialApply(t *testing.T) {
	recipes := map[string]Recipe{"vax": {ID: "vax", Function: "vms", Fields: []Field{
		{Key: "member", Kind: "string"}, {Key: "scsID", Kind: "number", Min: 1, Max: 65535}, {Key: "votes", Kind: "number", Min: 0, Max: 127, Default: 1},
	}}}
	def := Blank()
	for i, name := range []string{"VAXA", "VAXB", "VAXC"} {
		def.Nodes = append(def.Nodes, Node{ID: name, Name: name, Recipe: "vax", Config: map[string]any{"member": name, "scsID": 1025 + i}})
	}
	if plan := Diff(def, def.Clone(), recipes, nil); len(plan.Changes) != 0 {
		t.Fatalf("identical saved definitions: %+v", plan)
	}
	actual := normalizedForTest(t, def, recipes)
	if issues := Validate(actual, recipes, nil); len(issues) != 0 {
		t.Fatal(issues)
	}
	desired := def.Clone()
	desired.Nodes[2].Config["votes"] = 0
	desired = normalizedForTest(t, desired, recipes)
	// The first replacement succeeded. The second still has the original disk,
	// and the third failed before reaching its console.
	partial := actual.Clone()
	partial.Nodes = partial.Nodes[:2]
	partial.Nodes[0] = desired.Nodes[0]
	plan := Diff(desired, partial, recipes, nil)
	if len(plan.Issues) != 0 || len(plan.Changes) != 2 || plan.Changes[0].Node != "VAXB" || plan.Changes[0].Action != "rebuild" || plan.Changes[1].Node != "VAXC" || plan.Changes[1].Action != "start" {
		t.Fatalf("retry plan: %+v", plan)
	}
	desired.Nodes[2].Config["scsID"] = 1025
	if issues := Validate(desired, recipes, nil); len(issues) != 1 || issues[0].Field != "scsID" {
		t.Fatalf("duplicate ID: %+v", issues)
	}
}
