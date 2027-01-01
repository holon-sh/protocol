package runtimecontract_test

import (
	"encoding/json"
	"testing"

	"github.com/holon-sh/protocol/runtimecontract"
)

func TestReadingNoMethodsIsNotABuild(t *testing.T) {
	for _, tc := range []struct {
		read []string
		want string
	}{
		{nil, `{"app":"orders","sourceDigest":""}`},
		{[]string{}, `{"app":"orders","sourceDigest":"","read":[]}`},
	} {
		if sent, err := json.Marshal(runtimecontract.BuildSpec{App: "orders", Read: tc.read}); err != nil || string(sent) != tc.want {
			t.Errorf("Read %#v was sent as %s (%v)", tc.read, sent, err)
		}
	}
}
