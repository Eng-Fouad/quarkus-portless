package io.quarkiverse.portless.deployment;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

public class HostsFileManagerTest {

    @Test
    public void createsBlockInFreshFile() {
        List<String> result = HostsFileManager.mergeManagedBlock(
                List.of("127.0.0.1 localhost"),
                Map.of("quarkus.localhost", "127.0.0.1"));

        assertEquals(List.of(
                "127.0.0.1 localhost",
                "",
                HostsFileManager.BLOCK_START,
                "127.0.0.1 quarkus.localhost",
                HostsFileManager.BLOCK_END), result);
    }

    @Test
    public void replacesStaleBlockEntries() {
        List<String> existing = List.of(
                "127.0.0.1 localhost",
                "",
                HostsFileManager.BLOCK_START,
                "127.0.0.1 my-app.localhost3",
                "127.0.0.2 postgres.localhost3",
                "127.0.0.2 postgres.localhost",
                HostsFileManager.BLOCK_END,
                "10.0.0.1 corporate.example.com");

        Map<String, String> mappings = new LinkedHashMap<>();
        mappings.put("postgres.localhost", "127.0.0.2");
        mappings.put("quarkus.localhost", "127.0.0.1");

        List<String> result = HostsFileManager.mergeManagedBlock(existing, mappings);

        assertTrue(result.contains("127.0.0.2 postgres.localhost"));
        assertTrue(result.contains("127.0.0.1 quarkus.localhost"));
        assertTrue(result.stream().noneMatch(l -> l.contains("localhost3")),
                "stale entries from previous runs must be removed: " + result);
        assertTrue(result.contains("127.0.0.1 localhost"), "content before the block must survive");
        assertTrue(result.contains("10.0.0.1 corporate.example.com"), "content after the block must survive");
    }

    @Test
    public void isIdempotent() {
        Map<String, String> mappings = Map.of("quarkus.localhost", "127.0.0.1");
        List<String> once = HostsFileManager.mergeManagedBlock(List.of("127.0.0.1 localhost"), mappings);
        List<String> twice = HostsFileManager.mergeManagedBlock(once, mappings);
        assertEquals(once, twice);
    }

    @Test
    public void recognizesLegacyEndMarker() {
        List<String> existing = List.of(
                HostsFileManager.BLOCK_START,
                "127.0.0.2 postgres.localhost",
                HostsFileManager.LEGACY_BLOCK_END,
                "1.2.3.4 after.example.com");

        List<String> result = HostsFileManager.mergeManagedBlock(existing,
                Map.of("postgres.localhost", "127.0.0.2"));

        assertTrue(result.contains(HostsFileManager.BLOCK_END));
        assertTrue(result.contains("1.2.3.4 after.example.com"));
        assertEquals(1, result.stream().filter(l -> l.contains("postgres.localhost")).count());
    }
}
