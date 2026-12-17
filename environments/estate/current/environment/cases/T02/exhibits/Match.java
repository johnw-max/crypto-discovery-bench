record Batch(String partner,String contract,String currency,String number) {}
record Receipt(Batch ref, Long matchedAmount, boolean approved) {}
class Match {
  static String reconcile(Batch booked,long total, Receipt receipt) {
    if (!booked.equals(receipt.ref())) return "different reference";
    if (receipt.matchedAmount()==null) return "lock batch";
    return receipt.approved() && receipt.matchedAmount()==total ? "matched" : "review";
  }
}
