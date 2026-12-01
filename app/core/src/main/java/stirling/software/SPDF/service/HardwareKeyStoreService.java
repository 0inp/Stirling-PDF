package stirling.software.SPDF.service;

import java.net.InetAddress;
import java.net.NetworkInterface;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.MessageDigest;
import java.security.Provider;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import javax.security.auth.x500.X500Principal;

import org.bouncycastle.asn1.x500.RDN;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x500.style.BCStyle;
import org.bouncycastle.asn1.x500.style.IETFUtils;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.stereotype.Service;

import jakarta.servlet.http.HttpServletRequest;

import lombok.extern.slf4j.Slf4j;

import stirling.software.SPDF.exception.HardwareTokenException;
import stirling.software.SPDF.exception.HardwareTokenException.Code;
import stirling.software.SPDF.model.api.security.HardwareCertificateInfo;
import stirling.software.SPDF.model.api.security.HardwareKeyDevice;
import stirling.software.SPDF.model.api.security.HardwareKeyKind;
import stirling.software.SPDF.model.api.security.HardwarePresence;
import stirling.software.SPDF.model.api.security.HardwareSigningCapabilities;
import stirling.software.SPDF.model.api.security.HardwareSigningCapabilities.Pkcs11LibraryInfo;
import stirling.software.SPDF.model.api.security.Pkcs11TokenInfo;
import stirling.software.SPDF.pdf.signature.DistinguishedNames;
import stirling.software.SPDF.service.keysource.KeySources;
import stirling.software.SPDF.service.keysource.PinFailures;
import stirling.software.SPDF.service.keysource.PresenceRevision;
import stirling.software.SPDF.service.macos.MacKeychainProvider;
import stirling.software.SPDF.service.pkcs11.Pkcs11Module;
import stirling.software.SPDF.service.pkcs11.Pkcs11Tokens;
import stirling.software.SPDF.service.windows.SmartCardReaders;
import stirling.software.SPDF.service.windows.WindowsKeyLocation;
import stirling.software.common.util.ExceptionUtils;

/**
 * Bridges PDF signing to hardware-held keys: the Windows certificate store (via the JDK SunMSCAPI
 * provider) and USB / smart-card PKCS#11 tokens (via SunPKCS11). The private key never leaves the
 * token - the JCA routes the actual signing operation onto the hardware.
 *
 * <p>These code paths are gated to the desktop bundle. On a hosted server the backend cannot reach
 * a remote user's USB token anyway, and loading an arbitrary PKCS#11 driver library is effectively
 * native code execution, so PKCS#11 libraries are additionally restricted to an allowlist of
 * detected / configured driver paths.
 */
@Service
@Slf4j
public class HardwareKeyStoreService {

    public static final String SOURCE_WINDOWS_STORE = "WINDOWS_STORE";
    public static final String SOURCE_PKCS11 = "PKCS11";
    public static final String SOURCE_MACOS_KEYCHAIN = "MACOS_KEYCHAIN";

    private static final String WINDOWS_KEYSTORE_TYPE = "Windows-MY";
    private static final String MSCAPI_PROVIDER = "SunMSCAPI";
    private static final String PKCS11_BASE_PROVIDER = "SunPKCS11";

    /** Extra PKCS#11 driver libraries, absolute paths, comma/`File.pathSeparator` separated. */
    private static final String PKCS11_LIBRARIES_ENV = "STIRLING_PKCS11_LIBRARIES";

    /** Same as {@link #PKCS11_LIBRARIES_ENV} but as a JVM system property. */
    private static final String PKCS11_LIBRARIES_PROP = "stirling.pkcs11.libraries";

    private final String machineType;
    private final Pkcs11Tokens pkcs11Tokens;

    @Autowired
    public HardwareKeyStoreService(
            @Autowired(required = false) @Qualifier("machineType") String machineType) {
        this(machineType, Pkcs11Tokens.jdk());
    }

    HardwareKeyStoreService(String machineType, Pkcs11Tokens pkcs11Tokens) {
        this.machineType = machineType;
        this.pkcs11Tokens = pkcs11Tokens;
    }

    // ---------------------------------------------------------------------
    // Gating
    // ---------------------------------------------------------------------

    /**
     * True when running as the desktop bundle (local sidecar in the user's session). The Tauri
     * bundle sets {@code STIRLING_PDF_TAURI_MODE=true} (with {@code BROWSER_OPEN=false}, so
     * machineType is {@code Server-jar} there); the bare-jar desktop launcher instead yields a
     * {@code Client-*} machineType. Accept either.
     */
    public boolean isDesktop() {
        if (Boolean.parseBoolean(System.getProperty("STIRLING_PDF_TAURI_MODE", "false"))) {
            return true;
        }
        return machineType != null && machineType.startsWith("Client-");
    }

    public boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }

    private boolean windowsStoreSupported() {
        return isWindows() && Security.getProvider(MSCAPI_PROVIDER) != null;
    }

    private boolean macKeychainSupported() {
        return MacKeychainProvider.isSupported();
    }

    private boolean pkcs11Supported() {
        return Security.getProvider(PKCS11_BASE_PROVIDER) != null;
    }

    /** Reject anything that is not the desktop bundle reached over loopback. */
    public void assertLocalDesktop(HttpServletRequest request) {
        if (!isDesktop()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.hardwareSigningDesktopOnly",
                    "Hardware-backed signing is only available in the Stirling PDF desktop app");
        }
        if (request != null && !isLocalRequest(request.getRemoteAddr())) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.hardwareSigningLocalOnly",
                    "Hardware-backed signing can only be used from this device");
        }
    }

    /**
     * True when the request originates from this machine. Loopback (incl. IPv4-mapped IPv6 like
     * {@code ::ffff:127.0.0.1}) counts, as does any address bound to a local interface - so it
     * works whether the desktop app reaches the sidecar over {@code localhost} or a LAN IP, while
     * still rejecting other machines on the network.
     */
    static boolean isLocalRequest(String remoteAddr) {
        if (remoteAddr == null || remoteAddr.isBlank()) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByName(remoteAddr);
            if (addr.isLoopbackAddress() || addr.isAnyLocalAddress()) {
                return true;
            }
            return NetworkInterface.networkInterfaces()
                    .anyMatch(nif -> nif.inetAddresses().anyMatch(local -> local.equals(addr)));
        } catch (Exception e) {
            return false;
        }
    }

    // ---------------------------------------------------------------------
    // Capabilities
    // ---------------------------------------------------------------------

    public HardwareSigningCapabilities capabilities() {
        boolean desktop = isDesktop();
        if (!desktop) {
            return new HardwareSigningCapabilities(false, "", false, false, false, List.of());
        }
        return new HardwareSigningCapabilities(
                true,
                System.getProperty("os.name", ""),
                windowsStoreSupported(),
                macKeychainSupported(),
                pkcs11Supported(),
                detectPkcs11Libraries());
    }

    /**
     * Known driver install locations plus any paths configured via {@code
     * STIRLING_PKCS11_LIBRARIES}.
     */
    public List<Pkcs11LibraryInfo> detectPkcs11Libraries() {
        Map<String, List<String>> candidates = new LinkedHashMap<>();
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);

        if (os.contains("win")) {
            candidates.put(
                    "OpenSC",
                    List.of(
                            "C:\\Program Files\\OpenSC Project\\OpenSC\\pkcs11\\opensc-pkcs11.dll"));
            candidates.put(
                    "YubiKey (ykcs11)",
                    List.of("C:\\Program Files\\Yubico\\Yubico PIV Tool\\bin\\libykcs11.dll"));
            candidates.put("SafeNet eToken", List.of("C:\\Windows\\System32\\eTPKCS11.dll"));
            candidates.put(
                    "Thales/Gemalto IDPrime", List.of("C:\\Windows\\System32\\IDPrimePKCS11.dll"));
            candidates.put(
                    "SoftHSM2",
                    List.of(
                            "C:\\Program Files\\SoftHSM2\\lib\\softhsm2-x64.dll",
                            "C:\\SoftHSM2\\lib\\softhsm2-x64.dll"));
        } else if (os.contains("mac")) {
            candidates.put(
                    "OpenSC",
                    List.of(
                            "/Library/OpenSC/lib/opensc-pkcs11.so",
                            "/opt/homebrew/lib/opensc-pkcs11.so",
                            "/usr/local/lib/opensc-pkcs11.so"));
            candidates.put(
                    "YubiKey (ykcs11)",
                    List.of("/usr/local/lib/libykcs11.dylib", "/opt/homebrew/lib/libykcs11.dylib"));
            candidates.put(
                    "SoftHSM2",
                    List.of(
                            "/usr/local/lib/softhsm/libsofthsm2.so",
                            "/opt/homebrew/lib/softhsm/libsofthsm2.so"));
        } else {
            candidates.put(
                    "OpenSC",
                    List.of(
                            "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
                            "/usr/lib/opensc-pkcs11.so",
                            "/usr/lib64/opensc-pkcs11.so"));
            candidates.put(
                    "YubiKey (ykcs11)",
                    List.of(
                            "/usr/lib/x86_64-linux-gnu/libykcs11.so",
                            "/usr/local/lib/libykcs11.so"));
            candidates.put(
                    "SoftHSM2",
                    List.of(
                            "/usr/lib/softhsm/libsofthsm2.so",
                            "/usr/lib64/softhsm/libsofthsm2.so",
                            "/usr/local/lib/softhsm/libsofthsm2.so"));
        }

        List<Pkcs11LibraryInfo> result = new ArrayList<>();
        candidates.forEach(
                (name, paths) ->
                        paths.stream()
                                .filter(p -> Files.exists(Path.of(p)))
                                .findFirst()
                                .ifPresent(p -> result.add(new Pkcs11LibraryInfo(name, p))));

        for (String configured : configuredLibraries()) {
            if (Files.exists(Path.of(configured))
                    && result.stream().noneMatch(l -> sameFile(l.path(), configured))) {
                result.add(new Pkcs11LibraryInfo(fileName(configured), configured));
            }
        }
        return result;
    }

    private static List<String> configuredLibraries() {
        String env = System.getenv(PKCS11_LIBRARIES_ENV);
        String prop = System.getProperty(PKCS11_LIBRARIES_PROP);
        StringBuilder combined = new StringBuilder();
        if (env != null && !env.isBlank()) {
            combined.append(env);
        }
        if (prop != null && !prop.isBlank()) {
            if (!combined.isEmpty()) {
                combined.append(java.io.File.pathSeparator);
            }
            combined.append(prop);
        }
        if (combined.isEmpty()) {
            return List.of();
        }
        return Arrays.stream(combined.toString().split("[,;" + java.io.File.pathSeparator + "]"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .toList();
    }

    // ---------------------------------------------------------------------
    // Windows certificate store
    // ---------------------------------------------------------------------

    public KeyStore loadWindowsKeyStore() throws Exception {
        if (!windowsStoreSupported()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.windowsStoreUnavailable",
                    "The Windows certificate store is not available on this platform");
        }
        KeyStore ks = KeyStore.getInstance(WINDOWS_KEYSTORE_TYPE, MSCAPI_PROVIDER);
        ks.load(null, null);
        return ks;
    }

    public Provider windowsProvider() {
        return Security.getProvider(MSCAPI_PROVIDER);
    }

    /**
     * Signing certificates in the current user's store. A smart card certificate whose card is out
     * stays listed with {@code device.present=false}: SunMSCAPI cannot reach its key then, and
     * lists it as a bare certificate entry.
     */
    public List<HardwareCertificateInfo> listWindowsCertificates() throws Exception {
        KeyStore ks = loadWindowsKeyStore();
        List<String> readersWithCard = readersWithCard();
        List<HardwareCertificateInfo> certs = new ArrayList<>();
        for (String alias : Collections.list(ks.aliases())) {
            if (!(ks.getCertificate(alias) instanceof X509Certificate x509) || !canSign(x509)) {
                continue;
            }
            boolean keyReachable = ks.isKeyEntry(alias);
            HardwareKeyDevice device = WindowsKeyLocation.device(x509);
            if (!keyReachable && (device == null || !device.kind().isRemovableClass())) {
                continue;
            }
            Boolean onToken =
                    device != null && device.removable() != null
                            ? device.removable()
                            : WindowsKeyLocation.isOnToken(x509);
            HardwareKeyDevice located =
                    device == null
                            ? null
                            : KeySources.inOnlyReader(
                                    device.withPresent(keyReachable),
                                    keyReachable,
                                    readersWithCard);
            certs.add(toInfo(alias, x509, SOURCE_WINDOWS_STORE, onToken).withDevice(located));
        }
        return certs;
    }

    private static List<String> readersWithCard() {
        SmartCardReaders pcsc = SmartCardReaders.get();
        if (pcsc == null) {
            return List.of();
        }
        try {
            return pcsc.readers().stream()
                    .filter(SmartCardReaders.Reader::cardPresent)
                    .map(SmartCardReaders.Reader::name)
                    .toList();
        } catch (Throwable t) {
            return List.of();
        }
    }

    // ---------------------------------------------------------------------
    // macOS keychain (includes smart cards and YubiKeys via CryptoTokenKit)
    // ---------------------------------------------------------------------

    public KeyStore loadMacKeychain() throws Exception {
        if (!macKeychainSupported()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.macKeychainUnavailable",
                    "The macOS keychain is not available on this platform");
        }
        KeyStore ks =
                KeyStore.getInstance(MacKeychainProvider.KEYSTORE_TYPE, MacKeychainProvider.get());
        ks.load(null, null);
        return ks;
    }

    public Provider macKeychainProvider() {
        return MacKeychainProvider.get();
    }

    public List<HardwareCertificateInfo> listMacKeychainCertificates() throws Exception {
        return listSigningCertificates(loadMacKeychain(), SOURCE_MACOS_KEYCHAIN);
    }

    // ---------------------------------------------------------------------
    // PKCS#11 tokens
    // ---------------------------------------------------------------------

    /**
     * A configured, logged-in PKCS#11 keystore plus the provider that must service signing. Closing
     * logs the session out so the PIN-authenticated session does not outlive the request. The
     * provider stays cached (logout is C_Logout, not C_Finalize) so the next call reuses the same
     * C_Initialize. Single-user desktop model - logout is best-effort.
     *
     * @param slot the slot ID logged into, null when it could not be read without a PIN
     */
    public record Pkcs11Session(KeyStore keyStore, Provider provider, Long slot)
            implements AutoCloseable {
        @Override
        public void close() {
            if (provider instanceof java.security.AuthProvider authProvider) {
                try {
                    authProvider.logout();
                } catch (Exception e) {
                    // Not logged in / already logged out - nothing to clear.
                }
            }
        }
    }

    // One SunPKCS11 provider per driver+slot, reused across enumerate + sign. A PKCS#11 module
    // typically allows C_Initialize only once per process, so configuring a fresh provider on every
    // call races with the previous (not-yet-GC'd) one - the cause of "first sign fails, second
    // works". Reusing the provider keeps a single C_Initialize alive for the session.
    private final java.util.concurrent.ConcurrentHashMap<String, Provider> pkcs11Providers =
            new java.util.concurrent.ConcurrentHashMap<>();

    /**
     * Logs into the token in {@code slot}, or with none the only slot holding a token. A token
     * whose reader has a PIN pad takes no PIN: SunPKCS11 refuses one there, so a {@code pin} sent
     * anyway is dropped and the reader asks for it.
     *
     * @throws HardwareTokenException when the PIN is wrong or locked, or no token is in the slot
     */
    public Pkcs11Session openPkcs11(String libraryPath, Long slot, char[] pin) throws Exception {
        validateLibraryAllowed(libraryPath);
        if (!pkcs11Supported()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.pkcs11Unavailable", "PKCS#11 support is not available in this runtime");
        }
        Optional<Pkcs11Tokens.SlotState> before = slotState(libraryPath, slot);
        if (before.isPresent() && before.get().token() == null) {
            throw tokenAbsent();
        }
        Long loginSlot = before.map(Pkcs11Tokens.SlotState::id).orElse(slot);
        boolean pinPad =
                before.map(s -> (s.flags() & PinFailures.CKF_PROTECTED_AUTHENTICATION_PATH) != 0)
                        .orElse(false);
        char[] loginPin = pinPad ? null : pin;

        String cacheKey = libraryPath + "|" + loginSlot;
        Provider provider = cachedPkcs11Provider(cacheKey, libraryPath, loginSlot);
        try {
            KeyStore ks = KeyStore.getInstance("PKCS11", provider);
            ks.load(null, loginPin);
            return new Pkcs11Session(ks, provider, loginSlot);
        } catch (Exception e) {
            // A wrong PIN must not be retried: a second C_Login would burn the token's retry
            // counter twice per attempt and can lock the token. Only rebuild on provider/init
            // failures (e.g. token removed/re-inserted leaving a stale provider).
            throwIfTokenProblem(e, libraryPath, loginSlot);
            pkcs11Providers.remove(cacheKey, provider);
            Provider fresh = cachedPkcs11Provider(cacheKey, libraryPath, loginSlot);
            KeyStore ks = KeyStore.getInstance("PKCS11", fresh);
            try {
                ks.load(null, loginPin);
            } catch (Exception retryFailure) {
                throwIfTokenProblem(retryFailure, libraryPath, loginSlot);
                throw retryFailure;
            }
            return new Pkcs11Session(ks, fresh, loginSlot);
        }
    }

    private Provider cachedPkcs11Provider(String cacheKey, String libraryPath, Long slot) {
        try {
            return pkcs11Providers.computeIfAbsent(
                    cacheKey, k -> buildPkcs11Provider(libraryPath, slot));
        } catch (IllegalArgumentException e) {
            // SunPKCS11 configures against the slot list, so an empty reader fails here.
            throwIfTokenProblem(e, libraryPath, slot);
            throw e;
        }
    }

    private void throwIfTokenProblem(Exception failure, String libraryPath, Long slot) {
        Optional<Code> code =
                PinFailures.classify(
                        failure, slotState(libraryPath, slot).map(Pkcs11Tokens.SlotState::flags));
        if (code.isEmpty()) {
            return;
        }
        throw switch (code.get()) {
            case TOKEN_ABSENT -> tokenAbsent();
            case PIN_LOCKED -> pinLocked();
            default -> pinRejected(code.get());
        };
    }

    /**
     * The slot SunPKCS11 would log into, read without a PIN. Empty when the JDK's wrapper is not
     * reachable or the module does not answer, so callers keep their PIN-first behaviour.
     */
    private Optional<Pkcs11Tokens.SlotState> slotState(String allowlistedPath, Long slot) {
        if (!pkcs11Tokens.available()) {
            return Optional.empty();
        }
        try {
            return pkcs11Tokens.slotState(allowlistedPath, slot);
        } catch (Exception | LinkageError e) {
            log.debug(
                    "Could not read PKCS#11 token info for {}: {}",
                    allowlistedPath,
                    e.getMessage());
            return Optional.empty();
        }
    }

    // Must keep the word "PIN" in every translation: older frontends tell a rejected PIN from
    // other failures by matching it when the response carries no code.
    private static HardwareTokenException pinRejected(Code code) {
        return new HardwareTokenException(
                code,
                ExceptionUtils.createIllegalArgumentException(
                                "error.pkcs11PinRejected",
                                "The token rejected the PIN. Check it before trying again:"
                                        + " repeated wrong PINs lock the token.")
                        .getMessage());
    }

    private static HardwareTokenException pinLocked() {
        return new HardwareTokenException(
                Code.PIN_LOCKED,
                ExceptionUtils.createIllegalArgumentException(
                                "error.pkcs11PinLocked",
                                "The token's PIN is locked after too many wrong tries. Unlock it"
                                        + " with the token's own admin tool.")
                        .getMessage());
    }

    private static HardwareTokenException tokenAbsent() {
        return new HardwareTokenException(
                Code.TOKEN_ABSENT,
                ExceptionUtils.createIllegalArgumentException(
                                "error.hardwareTokenMissing",
                                "The smart card or security key holding this ID is not connected")
                        .getMessage());
    }

    private Provider buildPkcs11Provider(String libraryPath, Long slot) {
        StringBuilder config = new StringBuilder();
        config.append("--name=").append(providerName(libraryPath)).append('\n');
        config.append("library=").append(libraryPath).append('\n');
        if (slot != null) {
            config.append("slot=").append(slot).append('\n');
        }
        try {
            return Security.getProvider(PKCS11_BASE_PROVIDER).configure(config.toString());
        } catch (Exception e) {
            throw providerConfigFailure(e);
        }
    }

    // Keeps the cause: SunPKCS11's own message is only "Initialization failed", and the CKR_* that
    // PinFailures reads to tell a missing token from a broken driver is in the cause.
    static IllegalArgumentException providerConfigFailure(Exception configureFailure) {
        IllegalArgumentException failure =
                ExceptionUtils.createIllegalArgumentException(
                        "error.pkcs11ConfigFailed",
                        "Failed to initialise the PKCS#11 driver: {0}",
                        configureFailure.getMessage());
        failure.initCause(configureFailure);
        return failure;
    }

    public List<HardwareCertificateInfo> listPkcs11Certificates(
            String libraryPath, Long slot, char[] pin) throws Exception {
        try (Pkcs11Session session = openPkcs11(libraryPath, slot, pin)) {
            // With no slot given, resolving again could pick a token plugged in since login.
            HardwareKeyDevice device =
                    session.slot() == null ? null : slotDevice(libraryPath, session.slot());
            return listSigningCertificates(session.keyStore(), SOURCE_PKCS11).stream()
                    .map(info -> info.withDevice(device))
                    .toList();
        }
    }

    private HardwareKeyDevice slotDevice(String libraryPath, long slot) {
        return slotState(libraryPath, slot)
                .map(state -> pkcs11Device(libraryPath, state.info(), state.token()))
                .orElse(null);
    }

    /**
     * The tokens of an allowlisted module and their public signing certificates, read without a
     * PIN. A token that keeps its certificates private lists none until login: see {@link
     * Pkcs11TokenInfo#loginRequired()}.
     *
     * @throws IllegalArgumentException when the module is not allowlisted, or this runtime cannot
     *     read tokens without logging in
     */
    public List<Pkcs11TokenInfo> listPkcs11Tokens(String libraryPath, Long slot) throws Exception {
        validateLibraryAllowed(libraryPath);
        if (!pkcs11Supported() || !pkcs11Tokens.available()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.pkcs11Unavailable", "PKCS#11 support is not available in this runtime");
        }
        List<Pkcs11TokenInfo> tokens = new ArrayList<>();
        for (Pkcs11Tokens.Slot found :
                pkcs11Tokens.slots(libraryPath, slot, HardwareKeyStoreService::canSign)) {
            tokens.add(tokenInfo(libraryPath, found));
        }
        return tokens;
    }

    static Pkcs11TokenInfo tokenInfo(String libraryPath, Pkcs11Tokens.Slot found) {
        Pkcs11Module.TokenInfo token = found.token();
        HardwareKeyDevice device = pkcs11Device(libraryPath, found.info(), token);
        long flags = token == null ? 0L : token.flags();
        String label =
                !device.label().isEmpty()
                        ? device.label()
                        : token != null ? token.text().label() : found.info().description();
        return new Pkcs11TokenInfo(
                found.id(),
                label,
                device.manufacturer(),
                token == null ? null : emptyToNull(token.text().model()),
                token == null ? null : emptyToNull(token.text().serial()),
                device.kind(),
                token != null,
                (flags & PinFailures.CKF_PROTECTED_AUTHENTICATION_PATH) != 0,
                (flags & PinFailures.CKF_LOGIN_REQUIRED) != 0,
                found.certificates().stream()
                        .map(
                                c ->
                                        toInfo(c.alias(), c.certificate(), SOURCE_PKCS11, null)
                                                .withDevice(device))
                        .toList());
    }

    private static HardwareKeyDevice pkcs11Device(
            String libraryPath, Pkcs11Module.SlotInfo info, Pkcs11Module.TokenInfo token) {
        return KeySources.pkcs11Device(
                libraryPath,
                info.description(),
                info.flags(),
                token == null ? null : token.text(),
                token != null);
    }

    private static String emptyToNull(String value) {
        return value == null || value.isEmpty() ? null : value;
    }

    // ---------------------------------------------------------------------
    // Presence
    // ---------------------------------------------------------------------

    /**
     * A revision of what is connected, cheap enough to poll every second or two. It never loads a
     * keystore (SunMSCAPI's load can open dialogs) and never opens a PKCS#11 module that a listing
     * has not already opened. Empty when this platform's own store cannot be watched, so the caller
     * falls back to re-listing it.
     */
    public Optional<HardwarePresence> presence() {
        List<String> facts = new ArrayList<>();
        if (windowsStoreSupported()) {
            Optional<List<String>> store = WindowsKeyLocation.storeFacts();
            SmartCardReaders pcsc = SmartCardReaders.get();
            if (store.isEmpty() || pcsc == null) {
                return Optional.empty();
            }
            store.get().forEach(fact -> facts.add("store:" + fact));
            try {
                facts.addAll(readerFacts(pcsc.readers()));
            } catch (Throwable t) {
                return Optional.empty();
            }
        } else if (macKeychainSupported()) {
            // The keychain listing offers software identities too, so one imported or deleted
            // while the picker waits must change the revision as well.
            Optional<List<String>> tokens = MacKeychainProvider.identityFingerprints(true);
            Optional<List<String>> keychain = MacKeychainProvider.identityFingerprints(false);
            if (tokens.isEmpty() || keychain.isEmpty()) {
                return Optional.empty();
            }
            tokens.get().forEach(fingerprint -> facts.add("keychain-token:" + fingerprint));
            keychain.get().forEach(fingerprint -> facts.add("keychain:" + fingerprint));
        }
        facts.addAll(pkcs11Tokens.presenceFacts());
        return Optional.of(new HardwarePresence(PresenceRevision.of(facts)));
    }

    static List<String> readerFacts(List<SmartCardReaders.Reader> readers) {
        return readers.stream()
                .map(
                        r ->
                                "reader:"
                                        + r.name()
                                        + ":"
                                        + (r.cardPresent() ? "card" : "empty")
                                        + ":"
                                        + r.events())
                .toList();
    }

    /**
     * Reject driver paths that are not detected on disk / configured - blocks arbitrary DLL loads.
     */
    public void validateLibraryAllowed(String libraryPath) {
        if (libraryPath == null || libraryPath.isBlank()) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.pkcs11LibraryRequired", "A PKCS#11 driver library path is required");
        }
        Set<String> allowed =
                detectPkcs11Libraries().stream()
                        .map(Pkcs11LibraryInfo::path)
                        .collect(Collectors.toSet());
        boolean ok = allowed.stream().anyMatch(p -> sameFile(p, libraryPath));
        if (!ok) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.pkcs11LibraryNotAllowed",
                    "PKCS#11 driver is not in the allowed list. Add it via the"
                            + " STIRLING_PKCS11_LIBRARIES setting: {0}",
                    libraryPath);
        }
    }

    // ---------------------------------------------------------------------
    // Shared helpers
    // ---------------------------------------------------------------------

    private List<HardwareCertificateInfo> listSigningCertificates(KeyStore ks, String source)
            throws Exception {
        List<HardwareCertificateInfo> certs = new ArrayList<>();
        for (String alias : signingAliases(ks, source)) {
            X509Certificate cert = (X509Certificate) ks.getCertificate(alias);
            if (SOURCE_MACOS_KEYCHAIN.equals(source)) {
                boolean onToken = MacKeychainProvider.isOnToken(ks.getKey(alias, null));
                certs.add(toInfo(alias, cert, source, onToken).withDevice(keychainDevice(onToken)));
            } else {
                certs.add(toInfo(alias, cert, source, null));
            }
        }
        return certs;
    }

    /**
     * A keychain identity is on a CryptoTokenKit token or in a keychain. Which token is not read
     * here, so a token identity is the generic smart card with no reader name.
     */
    static HardwareKeyDevice keychainDevice(boolean onToken) {
        return onToken
                ? new HardwareKeyDevice(HardwareKeyKind.SMART_CARD, "", null, true, true, null)
                : new HardwareKeyDevice(HardwareKeyKind.SOFTWARE, "", null, false, true, null);
    }

    private static List<String> signingAliases(KeyStore ks, String source)
            throws KeyStoreException {
        List<String> aliases = new ArrayList<>();
        for (String alias : Collections.list(ks.aliases())) {
            if (isSigningEntry(ks, alias, source)) {
                aliases.add(alias);
            }
        }
        return aliases;
    }

    private static boolean isSigningEntry(KeyStore ks, String alias, String source)
            throws KeyStoreException {
        return ks.isKeyEntry(alias)
                && ks.getCertificate(alias) instanceof X509Certificate x509
                && canSign(x509)
                && signsWith(x509, source);
    }

    // The keychain provider signs only RSA and EC keys; a DSA or EdDSA identity would be offered
    // and then fail after the user picked it.
    private static boolean signsWith(X509Certificate cert, String source) {
        if (!SOURCE_MACOS_KEYCHAIN.equals(source)) {
            return true;
        }
        String algorithm = cert.getPublicKey().getAlgorithm();
        return "RSA".equals(algorithm) || "EC".equals(algorithm);
    }

    /**
     * The alias to sign with from a hardware {@code source}, refusing rather than guessing. The
     * Windows store and macOS keychain hold unrelated identities (code signing, VPN, Wi-Fi), so
     * they need an explicit alias; a PKCS#11 token holding exactly one signing certificate may omit
     * it. The alias must name a key entry whose certificate may sign. With {@code requireToken}, a
     * keychain identity must still be on the smart card or security key the user picked: the same
     * certificate in the login keychain answers to the same alias once the token is removed.
     *
     * <p>On a PKCS#11 token, {@code expectedSha256} wins over the alias when a signing entry has
     * that fingerprint: an alias read before login can name nothing once logged in, because a
     * certificate visible only after login that shares its label lengthens it to {@code
     * label/issuer/serial}.
     *
     * @param expectedSha256 hex SHA-256 of the certificate the user picked, or null
     * @throws IllegalArgumentException when no alias can be chosen, it names no usable entry, or a
     *     required token is not present
     */
    public String resolveSigningAlias(
            KeyStore ks,
            String requestedAlias,
            String source,
            boolean requireToken,
            String expectedSha256)
            throws GeneralSecurityException {
        if (SOURCE_PKCS11.equals(source) && expectedSha256 != null && !expectedSha256.isBlank()) {
            for (String alias : signingAliases(ks, source)) {
                if (sha256((X509Certificate) ks.getCertificate(alias))
                        .equalsIgnoreCase(expectedSha256.strip())) {
                    return alias;
                }
            }
        }
        if (requestedAlias == null || requestedAlias.isBlank()) {
            if (SOURCE_PKCS11.equals(source)) {
                List<String> candidates = signingAliases(ks, source);
                if (candidates.size() == 1) {
                    return candidates.get(0);
                }
            }
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.hardwareAliasRequired", "Choose which certificate to sign with");
        }
        if (!isSigningEntry(ks, requestedAlias, source)) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.hardwareAliasNotUsable",
                    "No certificate on this device can sign as {0}",
                    requestedAlias);
        }
        if (requireToken
                && SOURCE_MACOS_KEYCHAIN.equals(source)
                && !MacKeychainProvider.isOnToken(ks.getKey(requestedAlias, null))) {
            throw ExceptionUtils.createIllegalArgumentException(
                    "error.hardwareTokenMissing",
                    "The smart card or security key holding this ID is not connected");
        }
        return requestedAlias;
    }

    public static boolean isHardwareSource(String certType) {
        return SOURCE_WINDOWS_STORE.equals(certType)
                || SOURCE_MACOS_KEYCHAIN.equals(certType)
                || SOURCE_PKCS11.equals(certType);
    }

    /**
     * Whether a certificate's key usage permits signing. A CAC/PIV card carries an encryption-only
     * certificate beside the signing one, under the same name, issuer and expiry; offering it makes
     * the two indistinguishable and its signature invalid.
     */
    static boolean canSign(X509Certificate cert) {
        boolean[] keyUsage = cert.getKeyUsage();
        return keyUsage == null || keyUsage[0] || keyUsage[1]; // digitalSignature, nonRepudiation
    }

    /** Summarises {@code cert} for display; nothing in the result is secret. */
    public static HardwareCertificateInfo toInfo(
            String alias, X509Certificate cert, String source, Boolean onToken) {
        java.util.Date now = new java.util.Date();
        return new HardwareCertificateInfo(
                alias,
                source,
                cert.getSubjectX500Principal().getName(),
                DistinguishedNames.readable(cert.getSubjectX500Principal()),
                cert.getIssuerX500Principal().getName(),
                commonName(cert.getSubjectX500Principal()),
                commonName(cert.getIssuerX500Principal()),
                cert.getSerialNumber().toString(16),
                cert.getPublicKey().getAlgorithm(),
                cert.getNotBefore().toInstant().toString(),
                cert.getNotAfter().toInstant().toString(),
                now.after(cert.getNotAfter()),
                now.before(cert.getNotBefore()),
                onToken,
                sha256(cert),
                null);
    }

    /** Lowercase hex SHA-256 of the certificate's encoding. */
    public static String sha256(X509Certificate cert) {
        try {
            return HexFormat.of()
                    .formatHex(MessageDigest.getInstance("SHA-256").digest(cert.getEncoded()));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not fingerprint the certificate", e);
        }
    }

    private static String commonName(X500Principal principal) {
        try {
            X500Name x500Name = new X500Name(principal.getName());
            RDN[] rdns = x500Name.getRDNs(BCStyle.CN);
            if (rdns.length > 0) {
                return IETFUtils.valueToString(rdns[0].getFirst().getValue());
            }
        } catch (Exception e) {
            log.debug("Could not parse common name from {}", principal.getName());
        }
        return principal.getName();
    }

    private static String providerName(String libraryPath) {
        String base = fileName(libraryPath).replaceAll("[^a-zA-Z0-9]", "");
        if (base.isEmpty()) {
            base = "token";
        }
        return "StirlingHW" + base;
    }

    private static String fileName(String path) {
        try {
            return Path.of(path).getFileName().toString();
        } catch (Exception e) {
            return path;
        }
    }

    private static boolean sameFile(String a, String b) {
        if (a == null || b == null) {
            return false;
        }
        try {
            Path pa = Path.of(a);
            Path pb = Path.of(b);
            if (Files.exists(pa) && Files.exists(pb)) {
                return Files.isSameFile(pa, pb);
            }
            return pa.toAbsolutePath().normalize().equals(pb.toAbsolutePath().normalize());
        } catch (Exception e) {
            return a.equalsIgnoreCase(b);
        }
    }
}
