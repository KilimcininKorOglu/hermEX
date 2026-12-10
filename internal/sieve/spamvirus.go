package sieve

import (
	"strconv"
)

func (sc *Script) validateSpamTest(t Test) error {
	hasPercent, i, err := sc.scanSpamVirusTags(t, true)
	if err != nil {
		return err
	}
	if hasPercent {
		if err := sc.requireCap(t.Line, "spamtestplus"); err != nil {
			return err
		}
	} else if err := sc.requireCap(t.Line, "spamtest"); err != nil {
		return err
	}
	if i+1 != len(t.Args) || !isStrOrList(t.Args[i]) {
		return &CompileError{Line: t.Line, Message: "spamtest expects <value-list>"}
	}
	return nil
}

func (sc *Script) validateVirusTest(t Test) error {
	if err := sc.requireCap(t.Line, "virustest"); err != nil {
		return err
	}
	_, i, err := sc.scanSpamVirusTags(t, false)
	if err != nil {
		return err
	}
	if i+1 != len(t.Args) || !isStrOrList(t.Args[i]) {
		return &CompileError{Line: t.Line, Message: "virustest expects <value-list>"}
	}
	return nil
}

func (sc *Script) scanSpamVirusTags(t Test, allowPercent bool) (bool, int, error) {
	hasMatch, hasComp, hasPercent := false, false, false
	i := 0
	for i < len(t.Args) && t.Args[i].Kind == ArgTag {
		tag := t.Args[i].Text
		if allowPercent && tag == "percent" {
			if hasPercent {
				return false, 0, &CompileError{Line: t.Line, Message: "spamtest: duplicate :percent tag"}
			}
			hasPercent = true
			i++
			continue
		}
		step, err := sc.trackMatchAndComp(t.Args, i, tag, t.Line, &hasMatch, &hasComp)
		if err != nil {
			return false, 0, err
		}
		i += step
	}
	return hasPercent, i, nil
}

func (st *evalState) evalSpamTest(args []Arg) (bool, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	percent := false
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		if args[i].Text == "percent" {
			percent = true
			i++
			continue
		}
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return false, err
		}
		i += step
	}
	keys, err := st.expandList(argStrings(args[i]))
	if err != nil {
		return false, err
	}
	if spec.matchType == "count" {
		if !st.in.Spam.Tested {
			return st.matchCountValue(spec, 0, keys)
		}
		return st.matchCountValue(spec, 1, keys)
	}
	val := formatSpamValue(st.in.Spam, percent)
	return st.matchValues(spec, []string{val}, keys)
}

func formatSpamValue(info SpamInfo, percent bool) string {
	if !info.Tested {
		return "0"
	}
	if info.Score <= 0 {
		if percent {
			return "0"
		}
		return "1"
	}
	pct := computeSpamPercent(info)
	if percent {
		return strconv.Itoa(pct)
	}
	score10 := min(10, max(2, 1+(pct*9)/100))
	return strconv.Itoa(score10)
}

func computeSpamPercent(info SpamInfo) int {
	thresh := info.Threshold
	if thresh <= 0 {
		thresh = 8
	}
	pct := min(100, max(1, (info.Score*100)/(thresh*2)))
	if info.Spam && pct < 50 {
		return 50
	}
	return pct
}

func (st *evalState) evalVirusTest(args []Arg) (bool, error) {
	spec, keys, err := st.parseMatchSpecAndKeys(args)
	if err != nil {
		return false, err
	}
	if spec.matchType == "count" {
		if !st.in.Virus.Tested {
			return st.matchCountValue(spec, 0, keys)
		}
		return st.matchCountValue(spec, 1, keys)
	}
	level := virusTestedLevel(st.in.Virus)
	return st.matchValues(spec, []string{strconv.Itoa(level)}, keys)
}

func (st *evalState) parseMatchSpecAndKeys(args []Arg) (matchSpec, []string, error) {
	spec := matchSpec{comparator: "i;ascii-casemap", matchType: "is"}
	i := 0
	for i < len(args) && args[i].Kind == ArgTag {
		step, err := st.applyMatchTag(&spec, args, i)
		if err != nil {
			return spec, nil, err
		}
		i += step
	}
	keys, err := st.expandList(argStrings(args[i]))
	return spec, keys, err
}

func virusTestedLevel(v VirusInfo) int {
	if !v.Tested {
		return 0
	}
	if v.Level < 1 || v.Level > 5 {
		return 1
	}
	return v.Level
}
