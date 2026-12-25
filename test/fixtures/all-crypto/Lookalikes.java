package demo;

/** Own classes with crypto names, without a crypto import. */
public class Lookalikes {
    static class MD5Digest {}

    static class Mac {
        static Mac getInstance(String address) {
            return new Mac();
        }
    }

    void run() {
        new MD5Digest();
        Mac.getInstance("AES");
        String des = "DES";
    }
}
