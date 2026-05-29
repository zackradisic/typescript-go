package checker

import (
	"fmt"
	"io"
)

// WriteCacheSizes prints a per-checker count of every major Type-cache map
// on the Checker. Intended to be called once at end-of-run for diagnostic
// purposes; gated behind an env var at the call site.
//
// Output columns: cache name, count per checker, total across the pool.
func WriteCacheSizes(w io.Writer, checkers []*Checker) {
	if len(checkers) == 0 {
		fmt.Fprintln(w, "no checkers to report")
		return
	}

	type entry struct {
		name   string
		counts []int
	}
	add := func(rows *[]entry, name string, get func(*Checker) int) {
		counts := make([]int, len(checkers))
		total := 0
		for i, c := range checkers {
			counts[i] = get(c)
			total += counts[i]
		}
		if total == 0 {
			return
		}
		*rows = append(*rows, entry{name: name, counts: counts})
	}

	var rows []entry

	// Literal type caches
	add(&rows, "stringLiteralTypes", func(c *Checker) int { return len(c.stringLiteralTypes) })
	add(&rows, "numberLiteralTypes", func(c *Checker) int { return len(c.numberLiteralTypes) })
	add(&rows, "bigintLiteralTypes", func(c *Checker) int { return len(c.bigintLiteralTypes) })
	add(&rows, "enumLiteralTypes", func(c *Checker) int { return len(c.enumLiteralTypes) })
	add(&rows, "enumNaNLiteralTypes", func(c *Checker) int { return len(c.enumNaNLiteralTypes) })
	add(&rows, "uniqueESSymbolTypes", func(c *Checker) int { return len(c.uniqueESSymbolTypes) })

	// Structural composite caches
	add(&rows, "tupleTypes", func(c *Checker) int { return len(c.tupleTypes) })
	add(&rows, "unionTypes", func(c *Checker) int { return len(c.unionTypes) })
	add(&rows, "unionOfUnionTypes", func(c *Checker) int { return len(c.unionOfUnionTypes) })
	add(&rows, "intersectionTypes", func(c *Checker) int { return len(c.intersectionTypes) })
	add(&rows, "indexedAccessTypes", func(c *Checker) int { return len(c.indexedAccessTypes) })
	add(&rows, "templateLiteralTypes", func(c *Checker) int { return len(c.templateLiteralTypes) })
	add(&rows, "stringMappingTypes", func(c *Checker) int { return len(c.stringMappingTypes) })

	// Derived/instantiated type caches
	add(&rows, "cachedTypes", func(c *Checker) int { return len(c.cachedTypes) })
	add(&rows, "cachedSignatures", func(c *Checker) int { return len(c.cachedSignatures) })
	add(&rows, "instantiationExpressionTypes", func(c *Checker) int { return len(c.instantiationExpressionTypes) })
	add(&rows, "substitutionTypes", func(c *Checker) int { return len(c.substitutionTypes) })
	add(&rows, "reverseMappedCache", func(c *Checker) int { return len(c.reverseMappedCache) })
	add(&rows, "reverseHomomorphicMappedCache", func(c *Checker) int { return len(c.reverseHomomorphicMappedCache) })
	add(&rows, "iterationTypesCache", func(c *Checker) int { return len(c.iterationTypesCache) })
	add(&rows, "propertiesTypes", func(c *Checker) int { return len(c.propertiesTypes) })

	// Narrowing / contextual / flow
	add(&rows, "narrowedTypes", func(c *Checker) int { return len(c.narrowedTypes) })
	add(&rows, "assignmentReducedTypes", func(c *Checker) int { return len(c.assignmentReducedTypes) })
	add(&rows, "discriminatedContextualTypes", func(c *Checker) int { return len(c.discriminatedContextualTypes) })
	add(&rows, "flowLoopCache", func(c *Checker) int { return len(c.flowLoopCache) })
	add(&rows, "flowTypeCache", func(c *Checker) int { return len(c.flowTypeCache) })
	add(&rows, "subtypeReductionCache", func(c *Checker) int { return len(c.subtypeReductionCache) })
	add(&rows, "errorTypes", func(c *Checker) int { return len(c.errorTypes) })

	// Relation maps
	add(&rows, "subtypeRelation", func(c *Checker) int {
		if c.subtypeRelation == nil {
			return 0
		}
		return len(c.subtypeRelation.results)
	})
	add(&rows, "strictSubtypeRelation", func(c *Checker) int {
		if c.strictSubtypeRelation == nil {
			return 0
		}
		return len(c.strictSubtypeRelation.results)
	})
	add(&rows, "assignableRelation", func(c *Checker) int {
		if c.assignableRelation == nil {
			return 0
		}
		return len(c.assignableRelation.results)
	})
	add(&rows, "comparableRelation", func(c *Checker) int {
		if c.comparableRelation == nil {
			return 0
		}
		return len(c.comparableRelation.results)
	})
	add(&rows, "identityRelation", func(c *Checker) int {
		if c.identityRelation == nil {
			return 0
		}
		return len(c.identityRelation.results)
	})

	// Counters
	add(&rows, "TypeCount", func(c *Checker) int { return int(c.TypeCount) })
	add(&rows, "SymbolCount", func(c *Checker) int { return int(c.SymbolCount) })
	add(&rows, "TotalInstantiationCount", func(c *Checker) int { return int(c.TotalInstantiationCount) })

	fmt.Fprintf(w, "\n==== Checker cache sizes (N=%d) ====\n", len(checkers))
	fmt.Fprintf(w, "%-32s ", "cache")
	for i := range checkers {
		fmt.Fprintf(w, "%9s ", fmt.Sprintf("checker%d", i))
	}
	fmt.Fprintf(w, "%9s\n", "total")
	for _, r := range rows {
		fmt.Fprintf(w, "%-32s ", r.name)
		total := 0
		for _, n := range r.counts {
			fmt.Fprintf(w, "%9d ", n)
			total += n
		}
		fmt.Fprintf(w, "%9d\n", total)
	}
	fmt.Fprintln(w, "==== end ====")

	if len(checkers) >= 1 {
		fmt.Fprintln(w, "\n──── tuple types (checker0): arity, readonly, elementFlags ────")
		dumpTupleTypes(w, checkers[0])
	}
}

// dumpTupleTypes prints each tuple target type for the given checker, sorted
// by arity.
func dumpTupleTypes(w io.Writer, c *Checker) {
	type row struct {
		arity    int
		readonly bool
		flags    string
		hasLabel bool
	}
	var rows []row
	for _, t := range c.tupleTypes {
		tup := t.AsTupleType()
		if tup == nil {
			rows = append(rows, row{arity: -1})
			continue
		}
		r := row{arity: len(tup.elementInfos), readonly: tup.readonly}
		flagBuf := make([]byte, 0, r.arity)
		hasLabel := false
		for _, e := range tup.elementInfos {
			switch {
			case e.flags&ElementFlagsRequired != 0:
				flagBuf = append(flagBuf, '#')
			case e.flags&ElementFlagsOptional != 0:
				flagBuf = append(flagBuf, '?')
			case e.flags&ElementFlagsRest != 0:
				flagBuf = append(flagBuf, '.')
			default:
				flagBuf = append(flagBuf, '*')
			}
			if e.labeledDeclaration != nil {
				hasLabel = true
			}
		}
		r.flags = string(flagBuf)
		r.hasLabel = hasLabel
		rows = append(rows, r)
	}
	sortRows := func(rs []row) {
		for i := 1; i < len(rs); i++ {
			for j := i; j > 0 && rs[j-1].arity > rs[j].arity; j-- {
				rs[j-1], rs[j] = rs[j], rs[j-1]
			}
		}
	}
	sortRows(rows)
	for _, r := range rows {
		if r.arity == -1 {
			fmt.Fprintln(w, "  (non-tuple data; unexpected)")
			continue
		}
		fmt.Fprintf(w, "  arity=%-4d readonly=%-5v labels=%-5v flags=%q\n", r.arity, r.readonly, r.hasLabel, r.flags)
	}
}
