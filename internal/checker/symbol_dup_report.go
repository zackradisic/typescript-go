package checker

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"unsafe"

	"github.com/microsoft/typescript-go/internal/ast"
)

// WriteSymbolDupReport emits a measurement of how many transient symbols each
// checker has allocated, and how many of those are duplicated across checkers.
//
// Only meaningful when checkers were created with TSGO_SYMBOL_TRACK set —
// otherwise the tracking slices are nil and the report is a no-op.
//
// Methodology — conservative:
//
//   - "Bytes per checker" uses unsafe.Sizeof(ast.Symbol) as a lower bound. The
//     Declarations slice, Members/Exports SymbolTables, and any reachable
//     pointer targets are NOT counted. Real per-symbol cost is larger.
//
//   - "Duplicated" means: present in >1 checker under a stable cross-checker
//     handle. A handle is (Declarations[0].NodeId, Name, Flags, CheckFlags) —
//     all four components are stable across checkers because Declarations[0]
//     is a pointer into the shared AST and NodeId is the global atomic ID.
//     Symbols whose Declarations is empty have no stable AST anchor — they
//     are bucketed separately as "anonymous (no declaration)" and we make NO
//     cross-checker claim about them. This deliberately undercounts.
//
//   - "Declaration-anchored" overlap is essentially false-positive-free:
//     same NodeId means same syntactic anchor, and matching Name+Flags
//     means the same logical symbol on that anchor.
func WriteSymbolDupReport(w io.Writer, checkers []*Checker) {
	if len(checkers) == 0 {
		fmt.Fprintln(w, "no checkers")
		return
	}

	// Check whether tracking is on (any checker has a non-nil slice).
	anyTracked := false
	for _, c := range checkers {
		if c.trackedTransientSymbols != nil {
			anyTracked = true
			break
		}
	}
	if !anyTracked {
		fmt.Fprintln(w, "(symbol tracking not enabled — set TSGO_SYMBOL_TRACK to record)")
		return
	}

	fmt.Fprintf(w, "\n==== Checker symbol duplication (N=%d checkers) ====\n", len(checkers))
	fmt.Fprintln(w, "Tracked: only transient symbols created via checker.newSymbol (binder symbols on the AST are shared and not counted here).")

	// ── Section 1: Per-checker totals + estimated memory ────────────────────
	const sizeofSymbol = int(unsafe.Sizeof(ast.Symbol{}))
	totals := make([]int, len(checkers))
	for i, c := range checkers {
		totals[i] = len(c.trackedTransientSymbols)
	}
	fmt.Fprintln(w, "\n── Per-checker totals ──")
	fmt.Fprintf(w, "%-30s ", "metric")
	for i := range checkers {
		fmt.Fprintf(w, "%12s ", fmt.Sprintf("checker%d", i))
	}
	fmt.Fprintf(w, "%12s\n", "total")
	fmt.Fprintf(w, "%-30s ", "transient symbols")
	grand := 0
	for _, n := range totals {
		fmt.Fprintf(w, "%12s ", compactInt(n))
		grand += n
	}
	fmt.Fprintf(w, "%12s\n", compactInt(grand))
	fmt.Fprintf(w, "%-30s ", fmt.Sprintf("× sizeof(Symbol)=%d B", sizeofSymbol))
	for _, n := range totals {
		fmt.Fprintf(w, "%12s ", humanBytes(int64(n)*int64(sizeofSymbol)))
	}
	fmt.Fprintf(w, "%12s\n", humanBytes(int64(grand)*int64(sizeofSymbol)))

	// ── Section 2: Bucket by SymbolFlags ─────────────────────────────────────
	type flagBucket struct {
		flag  ast.SymbolFlags
		name  string
		count [4]int // resized below
	}
	flagsToTrack := []struct {
		flag ast.SymbolFlags
		name string
	}{
		{ast.SymbolFlagsProperty, "Property"},
		{ast.SymbolFlagsTypeParameter, "TypeParameter"},
		{ast.SymbolFlagsFunctionScopedVariable, "FunctionScopedVariable"},
		{ast.SymbolFlagsBlockScopedVariable, "BlockScopedVariable"},
		{ast.SymbolFlagsMethod, "Method"},
		{ast.SymbolFlagsTypeLiteral, "TypeLiteral"},
		{ast.SymbolFlagsObjectLiteral, "ObjectLiteral"},
		{ast.SymbolFlagsClass, "Class"},
		{ast.SymbolFlagsInterface, "Interface"},
		{ast.SymbolFlagsTypeAlias, "TypeAlias"},
		{ast.SymbolFlagsModule, "Module"},
		{ast.SymbolFlagsAlias, "Alias"},
		{ast.SymbolFlagsSignature, "Signature"},
		{ast.SymbolFlagsEnum, "Enum"},
		{ast.SymbolFlagsEnumMember, "EnumMember"},
	}

	fmt.Fprintln(w, "\n── Per-checker breakdown by SymbolFlag (counts only, no overlap claim) ──")
	fmt.Fprintf(w, "%-30s ", "flag")
	for i := range checkers {
		fmt.Fprintf(w, "%12s ", fmt.Sprintf("checker%d", i))
	}
	fmt.Fprintf(w, "%12s\n", "total")
	for _, ft := range flagsToTrack {
		counts := make([]int, len(checkers))
		for ci, c := range checkers {
			for _, s := range c.trackedTransientSymbols {
				if s.Flags&ft.flag != 0 {
					counts[ci]++
				}
			}
		}
		total := 0
		for _, n := range counts {
			total += n
		}
		if total == 0 {
			continue
		}
		fmt.Fprintf(w, "%-30s ", ft.name)
		for _, n := range counts {
			fmt.Fprintf(w, "%12s ", compactInt(n))
		}
		fmt.Fprintf(w, "%12s\n", compactInt(total))
	}

	// ── Section 3: Cross-checker overlap (declaration-anchored symbols) ─────
	//
	// Handle is a content-stable cross-checker identity for a transient symbol.
	// We include the hash of the ENTIRE Declarations slice (not just [0]) and
	// the ValueDeclaration NodeId, because:
	//
	//   - Some code paths append additional declarations (merges at line ~14080,
	//     late binding at ~15970). Two transients sharing Declarations[0] but
	//     with different tails are genuinely different symbols.
	//   - ValueDeclaration is set independently of Declarations and can differ
	//     even when Declarations slices match.
	//
	// Hashing all declarations is strictly more specific than using just [0],
	// so it can only undercount — it cannot introduce new false matches. ✓
	type handle struct {
		declHash   uint64 // FNV-1a hash of (len(Declarations), then each NodeId)
		valueDeclID ast.NodeId // 0 if nil
		nameHash   uint64 // FNV-1a hash of Name
		flags      ast.SymbolFlags
		checkFlags ast.CheckFlags
	}
	const fnvOffset = uint64(14695981039346656037)
	const fnvPrime = uint64(1099511628211)
	hashStr := func(s string) uint64 {
		h := fnvOffset
		for i := 0; i < len(s); i++ {
			h ^= uint64(s[i])
			h *= fnvPrime
		}
		return h
	}
	hashUint64 := func(h uint64, v uint64) uint64 {
		for i := 0; i < 8; i++ {
			h ^= v & 0xff
			h *= fnvPrime
			v >>= 8
		}
		return h
	}
	hashDecls := func(decls []*ast.Node) uint64 {
		h := fnvOffset
		h = hashUint64(h, uint64(len(decls)))
		for _, d := range decls {
			h = hashUint64(h, uint64(ast.GetNodeId(d)))
		}
		return h
	}
	makeHandle := func(s *ast.Symbol) handle {
		var valDeclID ast.NodeId
		if s.ValueDeclaration != nil {
			valDeclID = ast.GetNodeId(s.ValueDeclaration)
		}
		return handle{
			declHash:    hashDecls(s.Declarations),
			valueDeclID: valDeclID,
			nameHash:    hashStr(s.Name),
			flags:       s.Flags &^ ast.SymbolFlagsTransient,
			checkFlags:  s.CheckFlags,
		}
	}

	// seenCount: total occurrences of each handle across pool (includes
	//   within-checker re-binding — same handle hit N times by one checker is +N).
	// seenMask:  bitmask of which checkers' lists contain at least one symbol
	//   with this handle. popcount(mask) > 1  ⇒  cross-checker duplicate.
	// Supports up to 64 checkers (pool caps at 256, realistic ≤16).
	seenCount := make(map[handle]uint32)
	seenMask := make(map[handle]uint64)
	perCheckerAnchored := make([]int, len(checkers))
	perCheckerAnonymous := make([]int, len(checkers))
	for ci, c := range checkers {
		var bit uint64
		if ci < 64 {
			bit = uint64(1) << uint(ci)
		}
		for _, s := range c.trackedTransientSymbols {
			if len(s.Declarations) == 0 {
				perCheckerAnonymous[ci]++
				continue
			}
			perCheckerAnchored[ci]++
			h := makeHandle(s)
			seenCount[h]++
			seenMask[h] |= bit
		}
	}
	// dup = handles appearing in >1 checker (cross-checker duplicates only).
	dup := 0
	for _, mask := range seenMask {
		if bitsOnesCount(mask) > 1 {
			dup++
		}
	}

	fmt.Fprintln(w, "\n── Cross-checker overlap (declaration-anchored symbols only) ──")
	fmt.Fprintln(w, "Handle = (Declarations[0].NodeId, Name, Flags, CheckFlags). Stable across checkers because NodeIds come from a shared global atomic.")
	fmt.Fprintf(w, "%-30s ", "metric")
	for i := range checkers {
		fmt.Fprintf(w, "%12s ", fmt.Sprintf("checker%d", i))
	}
	fmt.Fprintf(w, "%12s\n", "total")
	fmt.Fprintf(w, "%-30s ", "anchored (with Declarations)")
	totalAnchored := 0
	for _, n := range perCheckerAnchored {
		fmt.Fprintf(w, "%12s ", compactInt(n))
		totalAnchored += n
	}
	fmt.Fprintf(w, "%12s\n", compactInt(totalAnchored))
	fmt.Fprintf(w, "%-30s ", "anonymous (no Declarations)")
	totalAnon := 0
	for _, n := range perCheckerAnonymous {
		fmt.Fprintf(w, "%12s ", compactInt(n))
		totalAnon += n
	}
	fmt.Fprintf(w, "%12s\n", compactInt(totalAnon))
	// For each unique source declaration, find the MAX times any single checker
	// transient-bound it. That's the minimum work any one checker had to do for
	// that declaration. The pool_total minus the sum of those maxes is a lower
	// bound on cross-checker duplication: a single hypothetical "global" checker
	// would still have had to do at least max(per-checker)-many transients per
	// declaration, since within-checker re-binding (e.g. per-instantiation) is
	// not avoidable just by collapsing the pool.
	maxPerDecl := make(map[handle]uint16) // re-walk to get max
	curPerCheckerCounts := make([]map[handle]uint16, len(checkers))
	for ci, c := range checkers {
		curPerCheckerCounts[ci] = make(map[handle]uint16)
		for _, s := range c.trackedTransientSymbols {
			if len(s.Declarations) == 0 {
				continue
			}
			curPerCheckerCounts[ci][makeHandle(s)]++
		}
	}
	for h := range seenCount {
		var best uint16
		for _, m := range curPerCheckerCounts {
			if v := m[h]; v > best {
				best = v
			}
		}
		maxPerDecl[h] = best
	}
	var floorWork uint64
	for _, v := range maxPerDecl {
		floorWork += uint64(v)
	}

	fmt.Fprintln(w)
	fmt.Fprintf(w, "  unique source declarations:                 %s\n", compactInt(len(seenCount)))
	fmt.Fprintf(w, "  declarations transient-bound in >1 checker: %s\n", compactInt(dup))
	if len(seenCount) > 0 {
		ratio := float64(totalAnchored) / float64(len(seenCount))
		fmt.Fprintf(w, "  transients per declaration (avg across pool): %.2f\n", ratio)
		// Lower bound on cross-checker waste: pool_total - sum(max(per-checker))
		// per declaration. The "max" represents work no collapsing could avoid.
		excess := int64(totalAnchored) - int64(floorWork)
		if excess < 0 {
			excess = 0
		}
		fmt.Fprintf(w, "  lower-bound minimum work (sum of per-decl max): %s symbols\n", compactInt(int(floorWork)))
		fmt.Fprintf(w, "  excess across pool (pool_total - min_work):  %s symbols  →  %s\n",
			compactInt(int(excess)), humanBytes(excess*int64(sizeofSymbol)))
		fmt.Fprintln(w, "    (if a single checker could perfectly mimic the busiest checker's")
		fmt.Fprintln(w, "     work per declaration, this many transient-symbol allocations would")
		fmt.Fprintln(w, "     be cross-checker duplication; lower bound, ignores reachable data)")
	}

	// ── Section 4: Top names by CROSS-CHECKER duplication only ─────────────
	// Only count symbols whose handle's checker-mask has popcount > 1 — i.e.,
	// the same logical late-bind happened independently in at least 2 different
	// checkers. Within-checker re-binding (generic instantiation amplification)
	// is NOT counted in this section.
	type nameStat struct{ key string; total, crossDup int }
	byName := make(map[string]*nameStat)
	for _, c := range checkers {
		for _, s := range c.trackedTransientSymbols {
			if len(s.Declarations) == 0 {
				continue
			}
			h := makeHandle(s)
			key := s.Name + "  [" + flagSummary(s.Flags&^ast.SymbolFlagsTransient) + "]"
			st, ok := byName[key]
			if !ok {
				st = &nameStat{key: key}
				byName[key] = st
			}
			st.total++
			if bitsOnesCount(seenMask[h]) > 1 {
				st.crossDup++
			}
		}
	}
	if len(byName) > 0 {
		// Top by CROSS-checker duplicate occurrences.
		ranked := make([]*nameStat, 0, len(byName))
		for _, st := range byName {
			if st.crossDup > 0 {
				ranked = append(ranked, st)
			}
		}
		sort.Slice(ranked, func(i, j int) bool { return ranked[i].crossDup > ranked[j].crossDup })
		if len(ranked) > 20 {
			ranked = ranked[:20]
		}
		if len(ranked) > 0 {
			fmt.Fprintln(w, "\n── Top symbol names by CROSS-CHECKER duplication ──")
			fmt.Fprintln(w, "Filter: symbol's handle (decls + name + flags) appears in ≥2 different checkers.")
			fmt.Fprintln(w, "Counts are total transient-symbol copies across the pool for that name.")
			fmt.Fprintln(w, "  cross-dup copies   total copies   name [flags]")
			for _, st := range ranked {
				fmt.Fprintf(w, "  %-12s       %-12s   %s\n",
					compactInt(st.crossDup), compactInt(st.total), st.key)
			}
		}

		// Top by within-checker re-binding amplification (handle appears many
		// times within one checker, e.g. per-instantiation transients).
		// Definition: popcount(mask) == 1 but seenCount[h] > 1, OR popcount > 1
		// with the in-checker count contributing.
		type ampStat struct{ key string; maxPerChecker int }
		byNameAmp := make(map[string]*ampStat)
		for ci, c := range checkers {
			perH := make(map[handle]int)
			for _, s := range c.trackedTransientSymbols {
				if len(s.Declarations) == 0 {
					continue
				}
				perH[makeHandle(s)]++
			}
			for _, s := range c.trackedTransientSymbols {
				if len(s.Declarations) == 0 {
					continue
				}
				h := makeHandle(s)
				if perH[h] <= 1 {
					continue
				}
				key := s.Name + "  [" + flagSummary(s.Flags&^ast.SymbolFlagsTransient) + "]"
				st, ok := byNameAmp[key]
				if !ok {
					st = &ampStat{key: key}
					byNameAmp[key] = st
				}
				if perH[h] > st.maxPerChecker {
					st.maxPerChecker = perH[h]
				}
			}
			_ = ci
		}
		if len(byNameAmp) > 0 {
			rankedAmp := make([]*ampStat, 0, len(byNameAmp))
			for _, st := range byNameAmp {
				rankedAmp = append(rankedAmp, st)
			}
			sort.Slice(rankedAmp, func(i, j int) bool { return rankedAmp[i].maxPerChecker > rankedAmp[j].maxPerChecker })
			if len(rankedAmp) > 20 {
				rankedAmp = rankedAmp[:20]
			}
			fmt.Fprintln(w, "\n── Top symbol names by WITHIN-CHECKER amplification ──")
			fmt.Fprintln(w, "Filter: same handle bound >1 times within at least one checker (generic instantiation, etc.).")
			fmt.Fprintln(w, "Count is the max within-checker re-bind count for that name.")
			fmt.Fprintln(w, "  max in 1 checker    name [flags]")
			for _, st := range rankedAmp {
				fmt.Fprintf(w, "  %-12s        %s\n", compactInt(st.maxPerChecker), st.key)
			}
		}
	}

	// ── Section 5: Top names by RAW count (no filter, no overlap claim) ─────
	type rawStat struct {
		name        string
		perChecker  []int
		total       int
	}
	rawByName := make(map[string]*rawStat)
	for ci, c := range checkers {
		for _, s := range c.trackedTransientSymbols {
			key := s.Name + "  [" + flagSummary(s.Flags&^ast.SymbolFlagsTransient) + "]"
			st, ok := rawByName[key]
			if !ok {
				st = &rawStat{name: key, perChecker: make([]int, len(checkers))}
				rawByName[key] = st
			}
			st.perChecker[ci]++
			st.total++
		}
	}
	rankedRaw := make([]*rawStat, 0, len(rawByName))
	for _, st := range rawByName {
		rankedRaw = append(rankedRaw, st)
	}
	sort.Slice(rankedRaw, func(i, j int) bool { return rankedRaw[i].total > rankedRaw[j].total })
	topN := 20
	if os.Getenv("TSGO_SYMBOL_REPORT_TOP_N") != "" {
		var n int
		fmt.Sscanf(os.Getenv("TSGO_SYMBOL_REPORT_TOP_N"), "%d", &n)
		if n > 0 {
			topN = n
		}
	}
	if len(rankedRaw) > topN {
		rankedRaw = rankedRaw[:topN]
	}
	if len(rankedRaw) > 0 {
		fmt.Fprintln(w, "\n── Top symbol names by RAW count (no filtering) ──")
		fmt.Fprintln(w, "Every transient symbol counted by its Name+Flags. Includes within-checker re-binding")
		fmt.Fprintln(w, "AND anonymous (no-declaration) symbols. No overlap claim — just raw counts.")
		fmt.Fprintf(w, "%-12s ", "total")
		for i := range checkers {
			fmt.Fprintf(w, "%10s ", fmt.Sprintf("checker%d", i))
		}
		fmt.Fprintln(w, "  name [flags]")
		for _, st := range rankedRaw {
			fmt.Fprintf(w, "%-12s ", compactInt(st.total))
			for _, n := range st.perChecker {
				fmt.Fprintf(w, "%10s ", compactInt(n))
			}
			fmt.Fprintln(w, " ", st.name)
		}
	}

	fmt.Fprintln(w, "==== end ====")
}

// bitsOnesCount returns the number of set bits in x (popcount).
func bitsOnesCount(x uint64) int {
	n := 0
	for x != 0 {
		n += int(x & 1)
		x >>= 1
	}
	return n
}

func compactInt(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1_000_000)
	case n >= 1_000:
		return fmt.Sprintf("%.1fk", float64(n)/1_000)
	default:
		return fmt.Sprintf("%d", n)
	}
}

func humanBytes(b int64) string {
	if b < 0 {
		return "-" + humanBytes(-b)
	}
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.2f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// flagSummary returns a short string of set SymbolFlag names.
func flagSummary(f ast.SymbolFlags) string {
	pairs := []struct {
		flag ast.SymbolFlags
		name string
	}{
		{ast.SymbolFlagsProperty, "Property"},
		{ast.SymbolFlagsTypeParameter, "TypeParameter"},
		{ast.SymbolFlagsFunctionScopedVariable, "FuncVar"},
		{ast.SymbolFlagsBlockScopedVariable, "BlockVar"},
		{ast.SymbolFlagsMethod, "Method"},
		{ast.SymbolFlagsTypeLiteral, "TypeLit"},
		{ast.SymbolFlagsObjectLiteral, "ObjLit"},
		{ast.SymbolFlagsClass, "Class"},
		{ast.SymbolFlagsInterface, "Interface"},
		{ast.SymbolFlagsTypeAlias, "TypeAlias"},
		{ast.SymbolFlagsModule, "Module"},
		{ast.SymbolFlagsAlias, "Alias"},
		{ast.SymbolFlagsSignature, "Signature"},
		{ast.SymbolFlagsEnum, "Enum"},
		{ast.SymbolFlagsEnumMember, "EnumMember"},
		{ast.SymbolFlagsOptional, "Optional"},
	}
	var parts []string
	for _, p := range pairs {
		if f&p.flag != 0 {
			parts = append(parts, p.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%x", uint32(f))
	}
	return strings.Join(parts, "|")
}
