package com.idsf.security;

import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

@Service
public class TotpService {

    private static final String BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    private static final SecureRandom RANDOM = new SecureRandom();
    private final String encryptionKey;

    public TotpService(@Value("${idsf.mfa.encryption-key:}") String encryptionKey) {
        this.encryptionKey = encryptionKey;
        key();
    }

    public String generateSecret() {
        byte[] secret = new byte[20];
        RANDOM.nextBytes(secret);
        return encodeBase32(secret);
    }

    public String encryptSecret(String secret) {
        byte[] nonce = new byte[12];
        RANDOM.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(), new GCMParameterSpec(128, nonce));
            byte[] encrypted = cipher.doFinal(secret.getBytes(StandardCharsets.UTF_8));
            ByteBuffer output = ByteBuffer.allocate(nonce.length + encrypted.length);
            output.put(nonce).put(encrypted);
            return Base64.getEncoder().encodeToString(output.array());
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Could not encrypt MFA secret", exception);
        }
    }

    public String decryptSecret(String ciphertext) {
        byte[] encoded = Base64.getDecoder().decode(ciphertext);
        if (encoded.length <= 12) {
            throw new IllegalStateException("Stored MFA secret is invalid");
        }
        byte[] nonce = new byte[12];
        byte[] encrypted = new byte[encoded.length - nonce.length];
        System.arraycopy(encoded, 0, nonce, 0, nonce.length);
        System.arraycopy(encoded, nonce.length, encrypted, 0, encrypted.length);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, nonce));
            return new String(cipher.doFinal(encrypted), StandardCharsets.UTF_8);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Could not decrypt MFA secret", exception);
        }
    }

    public Long matchingStep(String secret, String code, Instant now, Long lastUsedStep) {
        if (code == null || !code.matches("\\d{6}")) {
            return null;
        }
        long currentStep = now.getEpochSecond() / 30;
        for (long step = currentStep - 1; step <= currentStep + 1; step++) {
            if (lastUsedStep != null && step <= lastUsedStep) {
                continue;
            }
            byte[] expected = codeAtStep(secret, step).getBytes(StandardCharsets.US_ASCII);
            if (MessageDigest.isEqual(expected, code.getBytes(StandardCharsets.US_ASCII))) {
                return step;
            }
        }
        return null;
    }

    public String provisioningUri(String username, String secret) {
        String label = URLEncoder.encode("IDSF:" + username, StandardCharsets.UTF_8);
        String issuer = URLEncoder.encode("IDSF", StandardCharsets.UTF_8);
        return "otpauth://totp/" + label + "?secret=" + secret + "&issuer=" + issuer
                + "&algorithm=SHA1&digits=6&period=30";
    }

    String codeAtStep(String secret, long step) {
        byte[] key = decodeBase32(secret);
        try {
            Mac mac = Mac.getInstance("HmacSHA1");
            mac.init(new SecretKeySpec(key, "HmacSHA1"));
            byte[] digest = mac.doFinal(ByteBuffer.allocate(Long.BYTES).putLong(step).array());
            int offset = digest[digest.length - 1] & 0x0f;
            int binary = ((digest[offset] & 0x7f) << 24)
                    | ((digest[offset + 1] & 0xff) << 16)
                    | ((digest[offset + 2] & 0xff) << 8)
                    | (digest[offset + 3] & 0xff);
            return String.format(Locale.ROOT, "%06d", binary % 1_000_000);
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Could not calculate TOTP code", exception);
        }
    }

    private SecretKeySpec key() {
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(encryptionKey);
        } catch (IllegalArgumentException exception) {
            throw new IllegalStateException("IDSF_MFA_ENCRYPTION_KEY must be base64-encoded", exception);
        }
        if (decoded.length != 32) {
            throw new IllegalStateException("IDSF_MFA_ENCRYPTION_KEY must decode to exactly 32 bytes");
        }
        return new SecretKeySpec(decoded, "AES");
    }

    private static String encodeBase32(byte[] bytes) {
        StringBuilder output = new StringBuilder();
        int buffer = 0;
        int bits = 0;
        for (byte value : bytes) {
            buffer = (buffer << 8) | (value & 0xff);
            bits += 8;
            while (bits >= 5) {
                output.append(BASE32.charAt((buffer >> (bits - 5)) & 31));
                bits -= 5;
            }
        }
        if (bits > 0) {
            output.append(BASE32.charAt((buffer << (5 - bits)) & 31));
        }
        return output.toString();
    }

    private static byte[] decodeBase32(String value) {
        ByteBuffer output = ByteBuffer.allocate(value.length() * 5 / 8);
        int buffer = 0;
        int bits = 0;
        for (char character : value.toUpperCase(Locale.ROOT).toCharArray()) {
            int index = BASE32.indexOf(character);
            if (index < 0) {
                throw new IllegalArgumentException("Invalid TOTP secret");
            }
            buffer = (buffer << 5) | index;
            bits += 5;
            if (bits >= 8) {
                output.put((byte) ((buffer >> (bits - 8)) & 0xff));
                bits -= 8;
            }
        }
        byte[] decoded = new byte[output.position()];
        output.flip();
        output.get(decoded);
        return decoded;
    }
}
