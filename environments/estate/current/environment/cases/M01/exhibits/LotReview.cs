// Offline document review only. No connection to a production line.
public record Piece(string Cell,string Node,string Receiver,string Trust,string Batch,string Record);
public record Link(string Input,string Peer,string Active,string Accept);
public record Signoff(string Batch,string Record,bool Quality,bool Oem,string Scope);
public static class LotReview {
 public static string Inspect(Piece p, Link link, Signoff s, string signer, bool verified, bool withinTolerance) {
  if (!verified || signer!=link.Accept || p.Node!=link.Input || p.Receiver!=link.Peer || p.Trust!=link.Active) return "isolate";
  if (s.Scope!="production" || p.Batch!=s.Batch || p.Record!=s.Record || !withinTolerance) return "hold";
  if (!s.Quality || (p.Cell=="L2" && !s.Oem)) return "signature-pending";
  return "eligible-for-ledger-review";
 }
 public static bool ReferenceOnly(bool connected, decimal delta, int elapsed, decimal maxDelta, int limit)
  => connected && elapsed>=0 && elapsed<=limit && System.Math.Abs(delta)<=maxDelta;
}
