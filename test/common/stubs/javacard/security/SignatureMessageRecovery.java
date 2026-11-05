package javacard.security;

/**
 * Minimal plain-JVM stand-in for the Java Card {@code SignatureMessageRecovery}
 * interface (Java Card 3.0.5).  The unit suites only need the type so the
 * shared EMV engine can compile; the simulator/JVM stub does not implement the
 * ISO 9796-2 message-recovery path, and the card code treats an unavailable
 * signer as "DDA not personalized".
 */
public interface SignatureMessageRecovery {
    void init(Key theKey, byte theMode);

    short beginVerify(byte[] sigBuff, short sigOffset, short sigLength);

    short sign(byte[] inBuff, short inOffset, short inLength,
               byte[] sigBuff, short sigOffset, short[] outLength,
               short outLengthOffset);

    boolean verify(byte[] inBuff, short inOffset, short inLength);

    byte getAlgorithm();

    short getLength();

    void update(byte[] inBuff, short inOffset, short inLength);
}
