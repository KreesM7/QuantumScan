import java.security.MessageDigest;
import javax.crypto.Cipher;

final class AvailableFormats {
    static String[] names() throws Exception {
        return new String[] {
            Cipher.getInstance("AES/GCM/NoPadding").getAlgorithm(),
            MessageDigest.getInstance("SHA-256").getAlgorithm()
        };
    }
}
