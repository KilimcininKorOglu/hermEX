package jmap

import (
	"fmt"
	"strconv"
	"strings"
)

func resolveInvocationArgs(args map[string]any, prev [][]any, created map[string]string) (map[string]any, *SetError) {
	resolved := make(map[string]any, len(args))
	for k, v := range args {
		if strings.HasPrefix(k, "#") && len(k) > 1 {
			realKey := k[1:]
			refVal, serr := resolveRefValue(v, prev)
			if serr != nil {
				return nil, serr
			}
			resolved[realKey] = applyCreatedIDs(refVal, created)
			continue
		}
		resolved[k] = applyCreatedIDs(v, created)
	}
	return resolved, nil
}

func resolveRefValue(raw any, prev [][]any) (any, *SetError) {
	m, ok := raw.(map[string]any)
	if !ok {
		return nil, &SetError{Type: "invalidResultReference", Description: "result reference must be an object"}
	}
	ref := ResultReference{
		ResultOf: asString(m["resultOf"]),
		Name:     asString(m["name"]),
		Path:     asString(m["path"]),
	}
	target := findCallResponse(prev, ref.ResultOf, ref.Name)
	if target == nil {
		return nil, &SetError{Type: "invalidResultReference", Description: "referenced call not found"}
	}
	val, ok := evalJSONPointer(target, ref.Path)
	if !ok {
		return nil, &SetError{Type: "invalidResultReference", Description: "result reference pointer failed"}
	}
	return val, nil
}

func findCallResponse(prev [][]any, callID, name string) any {
	for i := range prev {
		row := prev[i]
		if len(row) < 3 {
			continue
		}
		gotName := asString(row[0])
		gotID := asString(row[2])
		if gotID == callID && gotName == name {
			return row[1]
		}
	}
	return nil
}

func evalJSONPointer(root any, pointer string) (any, bool) {
	if pointer == "" || pointer == "/" {
		return root, true
	}
	if !strings.HasPrefix(pointer, "/") {
		return nil, false
	}
	segs := strings.Split(pointer[1:], "/")
	return walkPointer(root, segs)
}

func walkPointer(cur any, segs []string) (any, bool) {
	if len(segs) == 0 {
		return cur, true
	}
	seg := unescapePointer(segs[0])
	if seg == "*" {
		arr, ok := cur.([]any)
		if !ok {
			return nil, false
		}
		return walkWildcard(arr, segs[1:])
	}
	switch node := cur.(type) {
	case map[string]any:
		next, ok := node[seg]
		if !ok {
			return nil, false
		}
		return walkPointer(next, segs[1:])
	case []any:
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= len(node) {
			return nil, false
		}
		return walkPointer(node[idx], segs[1:])
	default:
		return nil, false
	}
}

func walkWildcard(arr []any, rest []string) ([]any, bool) {
	out := make([]any, 0, len(arr))
	for i := range arr {
		v, ok := walkPointer(arr[i], rest)
		if !ok {
			continue
		}
		if sub, isArr := v.([]any); isArr && len(rest) > 0 && containsWildcard(rest) {
			out = append(out, sub...)
			continue
		}
		out = append(out, v)
	}
	return out, true
}

func containsWildcard(segs []string) bool {
	for i := range segs {
		if segs[i] == "*" {
			return true
		}
	}
	return false
}

func unescapePointer(s string) string {
	s = strings.ReplaceAll(s, "~1", "/")
	return strings.ReplaceAll(s, "~0", "~")
}

func applyCreatedIDs(v any, created map[string]string) any {
	if len(created) == 0 {
		return v
	}
	switch x := v.(type) {
	case string:
		return substituteCreatedStr(x, created)
	case []any:
		out := make([]any, len(x))
		for i := range x {
			out[i] = applyCreatedIDs(x[i], created)
		}
		return out
	case map[string]any:
		return applyCreatedMap(x, created)
	default:
		return v
	}
}

func substituteCreatedStr(s string, created map[string]string) string {
	if strings.HasPrefix(s, "#") {
		if mapped, ok := created[s[1:]]; ok {
			return mapped
		}
	}
	return s
}

func applyCreatedMap(m map[string]any, created map[string]string) map[string]any {
	out := make(map[string]any, len(m))
	for k, val := range m {
		nk := substituteCreatedStr(k, created)
		out[nk] = applyCreatedIDs(val, created)
	}
	return out
}

func asString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	if v == nil {
		return ""
	}
	return fmt.Sprintf("%v", v)
}
