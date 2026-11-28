// NeuroSploit Ghidra headless script: locate cryptographic constants and tables.
//
// Usage (headless): ... -postScript NsCryptoConstants.java <out.jsonl>
//
// Finds well-known algorithm constants in initialised memory (AES S-box, DES
// permutation, ChaCha/Salsa sigma, SHA-256 initial state, MD5 init, RC4-style
// identity tables). The point is not to list crypto but to tell which algorithm a
// routine implements, so the analyst can check the mode, key source and IV, and
// to spot custom or deprecated primitives (DES, RC4, MD5) in reachable code.
//
// @category NeuroSploit

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.MemoryBlock;

import java.io.File;
import java.io.FileWriter;
import java.io.PrintWriter;

public class NsCryptoConstants extends GhidraScript {

    private static final Object[][] SIGNATURES = {
        { "AES (Rijndael S-box)", new byte[]{ 0x63, 0x7C, 0x77, 0x7B, (byte) 0xF2, 0x6B, 0x6F, (byte) 0xC5, 0x30, 0x01, 0x67, 0x2B, (byte) 0xFE, (byte) 0xD7, (byte) 0xAB, 0x76 }, "modern; check mode (ECB is unsafe), IV reuse and key source" },
        { "AES (inverse S-box)", new byte[]{ 0x52, 0x09, 0x6A, (byte) 0xD5, 0x30, 0x36, (byte) 0xA5, 0x38, (byte) 0xBF, 0x40, (byte) 0xA3, (byte) 0x9E, (byte) 0x81, (byte) 0xF3, (byte) 0xD7, (byte) 0xFB }, "decryption path of AES" },
        { "DES (initial permutation)", new byte[]{ 58, 50, 42, 34, 26, 18, 10, 2 }, "deprecated; 56-bit key" },
        { "ChaCha20/Salsa20 sigma", "expand 32-byte k".getBytes(), "modern stream cipher; check nonce uniqueness" },
        { "SHA-256 initial state", new byte[]{ 0x6A, 0x09, (byte) 0xE6, 0x67, (byte) 0xBB, 0x67, (byte) 0xAE, (byte) 0x85 }, "check it is not used for password hashing without a KDF" },
        { "MD5 initial state", new byte[]{ 0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xAB, (byte) 0xCD, (byte) 0xEF }, "broken for integrity/signatures" },
        { "SHA-1 initial state", new byte[]{ 0x67, 0x45, 0x23, 0x01, (byte) 0xEF, (byte) 0xCD, (byte) 0xAB, (byte) 0x89 }, "broken for signatures" },
        { "CRC32 table", new byte[]{ 0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, (byte) 0x96 }, "not a security primitive; check it is not used as one" },
    };

    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        File out = new File(args.length > 0 ? args[0] : "ns_crypto_constants.jsonl");
        int hits = 0;
        try (PrintWriter pw = new PrintWriter(new FileWriter(out))) {
            for (MemoryBlock block : currentProgram.getMemory().getBlocks()) {
                if (!block.isInitialized() || monitor.isCancelled()) continue;
                for (Object[] sig : SIGNATURES) {
                    byte[] pat = (byte[]) sig[1];
                    Address start = block.getStart();
                    Address cur = start;
                    int perBlock = 0;
                    while (cur != null && perBlock < 8) {
                        Address found = currentProgram.getMemory().findBytes(cur, block.getEnd(), pat, null, true, monitor);
                        if (found == null) break;
                        Function f = getFunctionContaining(found);
                        // The routine that reads the table is the one worth looking at.
                        String refFn = "";
                        for (ghidra.program.model.symbol.Reference r : getReferencesTo(found)) {
                            Function rf = getFunctionContaining(r.getFromAddress());
                            if (rf != null) { refFn = rf.getName(); break; }
                        }
                        pw.println("{\"algorithm\":\"" + sig[0] + "\",\"address\":\"" + found + "\",\"block\":\"" + block.getName()
                            + "\",\"in_function\":\"" + (f == null ? "" : f.getName()) + "\",\"referenced_by\":\"" + refFn
                            + "\",\"note\":\"" + sig[2] + "\"}");
                        hits++;
                        perBlock++;
                        cur = found.add(1);
                    }
                }
            }
        }
        println("[NeuroSploit] NsCryptoConstants: " + hits + " hit(s) -> " + out.getAbsolutePath());
    }
}
