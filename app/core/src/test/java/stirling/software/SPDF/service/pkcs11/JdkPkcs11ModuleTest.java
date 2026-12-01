package stirling.software.SPDF.service.pkcs11;

import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

/**
 * Guards the JDK-internal PKCS#11 wrapper this reader binds by reflection: a JDK that renames a
 * member, or a test or launch config that stops exporting the package, fails here instead of
 * silently sending every user to PIN-first.
 */
class JdkPkcs11ModuleTest {

    @Test
    void wrapperIsExportedAndHasEveryMemberWeBind() {
        assertTrue(
                JdkPkcs11Module.available(),
                "sun.security.pkcs11.wrapper is not reachable: check --add-exports in build.gradle"
                        + " and Add-Exports in app/core/build.gradle");
    }
}
