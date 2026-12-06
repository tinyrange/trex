package value

import (
	"fmt"
	"go.starlark.net/starlark"
)

// Attempt calls a script function and captures its value or evaluation error.
func Attempt(thread *starlark.Thread, _ *starlark.Builtin, args starlark.Tuple, kwargs []starlark.Tuple) (starlark.Value, error) {
	var callback starlark.Callable
	arguments := starlark.Value(starlark.None)
	keywordArguments := starlark.Value(starlark.None)
	if err := starlark.UnpackArgs("attempt", args, kwargs, "callback", &callback, "args?", &arguments, "kwargs?", &keywordArguments); err != nil {
		return nil, err
	}

	callArgs := starlark.Tuple{}
	if arguments != starlark.None {
		iterable, ok := arguments.(starlark.Iterable)
		if !ok {
			return nil, fmt.Errorf("attempt: args must be iterable")
		}
		iterator := iterable.Iterate()
		defer iterator.Done()
		var value starlark.Value
		for iterator.Next(&value) {
			callArgs = append(callArgs, value)
		}
	}

	callKwargs := []starlark.Tuple{}
	if keywordArguments != starlark.None {
		dictionary, ok := keywordArguments.(*starlark.Dict)
		if !ok {
			return nil, fmt.Errorf("attempt: kwargs must be a dict")
		}
		for _, item := range dictionary.Items() {
			name, ok := starlark.AsString(item[0])
			if !ok {
				return nil, fmt.Errorf("attempt: keyword name must be a string")
			}
			callKwargs = append(callKwargs, starlark.Tuple{starlark.String(name), item[1]})
		}
	}

	value, err := starlark.Call(thread, callback, callArgs, callKwargs)
	fields := map[string]starlark.Value{
		"ok":    starlark.Bool(err == nil),
		"value": value,
		"error": starlark.String(""),
	}
	if err != nil {
		fields["value"] = starlark.None
		fields["error"] = starlark.String(err.Error())
	}
	return NewRecord(fields), nil
}
