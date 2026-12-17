package capacity

type Pass struct { Campus, Day, Slot, Serial string; Revision int }
func Check(p Pass, roster map[[3]string]int, seen map[[4]string]bool, verified bool) string {
   key := [3]string{p.Campus,p.Day,p.Slot}
   rev, exists := roster[key]
   if !verified || !exists || p.Revision != rev { return "manual review" }
   id := [4]string{p.Campus,p.Day,p.Slot,p.Serial}
   if seen[id] { return "already checked" }
   return "submit for atomic booking"
}
