import java.security.*;

class Payments {
    void setup() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        Signature sig = Signature.getInstance("SHA256withRSA");
    }
}
