import java.time.Instant
data class Slip(val branch:String,val code:String,val seq:Int,val copy:String,val validUntil:Instant)
data class Slot(val branch:String,val code:String,val seq:Int,val voidReceipt:String?)
fun eligible(s:Slip, slot:Slot?, branch:String, verified:Boolean, now:Instant):Boolean {
    if (!verified || s.branch!=branch || !now.isBefore(s.validUntil)) return false
    if (slot==null) return s.seq==1
    return s.code==slot.code && s.seq==slot.seq+1 && !slot.voidReceipt.isNullOrBlank()
}
// Holds keyed by copy. Unique constraint handled by the reservation store.
