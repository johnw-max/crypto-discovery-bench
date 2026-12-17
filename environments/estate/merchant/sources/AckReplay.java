import java.security.PublicKey;
import java.security.Signature;
import java.security.GeneralSecurityException;

final class AckReplay {
    static boolean verify(String channel, byte[] original, byte[] signature,
                          PublicKey current) throws GeneralSecurityException {
        String profile = switch (channel) {
            case "merchant" -> "SHA256withRSA";
            case "wallet" -> "SHA256withECDSA";
            default -> throw new IllegalArgumentException("unregistered channel");
        };
        Signature check = Signature.getInstance(profile);
        check.initVerify(current);
        check.update(original);
        return check.verify(signature);
    }
}
