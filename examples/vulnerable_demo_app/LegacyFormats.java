import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import javax.crypto.Cipher;

// Fictional capability list used by the legacy desktop client.
final class LegacyFormats {
    static String[] names() throws Exception {
        return new String[] {
            Cipher.getInstance("DES").getAlgorithm(),
            Cipher.getInstance("DESede").getAlgorithm(),
            Cipher.getInstance("RC4").getAlgorithm(),
            Cipher.getInstance("AES/ECB/PKCS5Padding").getAlgorithm(),
            MessageDigest.getInstance("SHA-1").getAlgorithm(),
            KeyPairGenerator.getInstance("RSA").getAlgorithm(),
            KeyPairGenerator.getInstance("DSA").getAlgorithm()
        };
    }
}
