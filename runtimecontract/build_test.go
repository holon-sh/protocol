package runtimecontract_test

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/holon-sh/protocol/runtimecontract"
)

func TestReadingNoMethodsIsNotABuild(t *testing.T) {
	for _, tc := range []struct {
		read []string
		sent string
	}{
		{nil, `{"app":"orders","sourceDigest":""}`},
		{[]string{}, `{"app":"orders","sourceDigest":"","read":[]}`},
		{[]string{"tools/list"}, `{"app":"orders","sourceDigest":"","read":["tools/list"]}`},
	} {
		var received runtimecontract.BuildSpec
		sent, err := json.Marshal(runtimecontract.BuildSpec{App: "orders", Read: tc.read})
		if err == nil {
			err = json.Unmarshal(sent, &received)
		}
		if err != nil || string(sent) != tc.sent || (received.Read == nil) != (tc.read == nil) || !slices.Equal(received.Read, tc.read) {
			t.Errorf("Read %#v was sent as %s and received as %#v (%v)", tc.read, sent, received.Read, err)
		}
	}
}
