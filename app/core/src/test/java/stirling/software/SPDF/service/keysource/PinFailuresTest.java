package stirling.software.SPDF.service.keysource;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.security.ProviderException;
import java.util.Optional;

import javax.security.auth.login.FailedLoginException;
import javax.security.auth.login.LoginException;

import org.junit.jupiter.api.Test;

import stirling.software.SPDF.exception.HardwareTokenException.Code;

class PinFailuresTest {

    private static Exception wrapped(String ckr) {
        LoginException login = new LoginException();
        login.initCause(new Exception(ckr));
        return new java.io.IOException("load failed", login);
    }

    @Test
    void wrongPinIsRefinedByTheTokenCounterFlags() {
        Exception failure = wrapped("CKR_PIN_INCORRECT");
        assertEquals(
                Optional.of(Code.PIN_INCORRECT), PinFailures.classify(failure, Optional.of(0L)));
        assertEquals(
                Optional.of(Code.PIN_COUNT_LOW),
                PinFailures.classify(failure, Optional.of(PinFailures.CKF_USER_PIN_COUNT_LOW)));
        assertEquals(
                Optional.of(Code.PIN_FINAL_TRY),
                PinFailures.classify(
                        failure,
                        Optional.of(
                                PinFailures.CKF_USER_PIN_COUNT_LOW
                                        | PinFailures.CKF_USER_PIN_FINAL_TRY)));
        assertEquals(
                Optional.of(Code.PIN_LOCKED),
                PinFailures.classify(failure, Optional.of(PinFailures.CKF_USER_PIN_LOCKED)));
    }

    @Test
    void wrongPinWithoutTokenInfoIsPlainIncorrect() {
        assertEquals(
                Optional.of(Code.PIN_INCORRECT),
                PinFailures.classify(wrapped("CKR_PIN_LEN_RANGE"), Optional.empty()));
        FailedLoginException failed = new FailedLoginException();
        assertEquals(
                Optional.of(Code.PIN_INCORRECT),
                PinFailures.classify(new java.io.IOException("x", failed), Optional.empty()));
    }

    @Test
    void lockedReturnValueIsLockedWhateverTheFlags() {
        assertEquals(
                Optional.of(Code.PIN_LOCKED),
                PinFailures.classify(wrapped("CKR_PIN_LOCKED"), Optional.of(0L)));
    }

    @Test
    void anyOtherPinReturnValueStillCountsAsAWrongPin() {
        assertEquals(
                Optional.of(Code.PIN_INCORRECT),
                PinFailures.classify(wrapped("CKR_PIN_EXPIRED"), Optional.empty()));
    }

    @Test
    void missingTokenIsTokenAbsent() {
        assertEquals(
                Optional.of(Code.TOKEN_ABSENT),
                PinFailures.classify(wrapped("CKR_TOKEN_NOT_PRESENT"), Optional.empty()));
        assertEquals(
                Optional.of(Code.TOKEN_ABSENT),
                PinFailures.classify(
                        new IllegalArgumentException(
                                "Failed to initialise the PKCS#11 driver: slotListIndex is 0 but"
                                        + " token only has 0 slots"),
                        Optional.empty()));
        assertEquals(
                Optional.of(Code.TOKEN_ABSENT),
                PinFailures.classify(new LoginException("No token present"), Optional.empty()));
    }

    @Test
    void otherFailuresAreNotClassified() {
        assertEquals(
                Optional.empty(),
                PinFailures.classify(new ProviderException("CKR_GENERAL_ERROR"), Optional.of(0L)));
        assertEquals(
                Optional.empty(), PinFailures.classify(new RuntimeException(), Optional.empty()));
    }
}
