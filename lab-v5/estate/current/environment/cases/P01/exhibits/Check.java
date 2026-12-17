record License(String number,int version,String office) {}
class Check {
 static String classify(License card,String office,int epoch,int minimum,
    java.util.Set<License> revoked,boolean signature,boolean listVerified) {
   if (!signature || !listVerified || epoch < minimum || !card.office().equals(office))
     return "counter";
   return revoked.contains(card) ? "withdrawn" : "current";
 }
}
