package stirling.software.SPDF.service.pkcs11;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.List;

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

    @Test
    void aShortBatchDoesNotEndTheSearch() throws Exception {
        Deque<long[]> batches =
                new ArrayDeque<>(List.of(new long[] {1}, new long[] {2, 3}, new long[0]));
        assertEquals(List.of(1L, 2L, 3L), JdkPkcs11Module.drain(batches::pop));
        assertTrue(batches.isEmpty());
    }
}
