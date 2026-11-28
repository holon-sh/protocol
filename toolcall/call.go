package toolcall

import (
	"encoding/json/jsontext"
	"errors"
	"fmt"

	"github.com/holon-sh/protocol"
)

type Call struct {
	App       string         `json:"app"`
	Name      string         `json:"name"`
	Arguments jsontext.Value `json:"arguments"`
}

func (c *Call) UnmarshalJSON(data []byte) error {
	type plain Call
	var call plain
	if err := protocol.DecodeJSONStrict(data, &call); err != nil {
		return err
	}
	if !protocol.ValidAppName(call.App) {
		return fmt.Errorf("app %q is not an app name", call.App)
	}
	if !protocol.ValidMCPName(call.Name) {
		return fmt.Errorf("tool %q is not an MCP name", call.Name)
	}
	if call.Arguments.Kind() != '{' {
		return errors.New("arguments is a JSON object, {} when there are none")
	}
	*c = Call(call)
	return nil
}
