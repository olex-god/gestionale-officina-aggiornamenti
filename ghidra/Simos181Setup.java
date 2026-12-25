// Prepara un dump INT_FLASH Simos 18.1 (TC1791, 4 MB) importato come Raw Binary
// a base 0x80000000: mappa di memoria, alias, RAM, registri globali, punti di ingresso.
// Eseguire PRIMA dell'analisi automatica.
//@category Simos18
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.lang.Register;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import java.math.BigInteger;

public class Simos181Setup extends GhidraScript {

    private Memory mem;

    private void cut(long at) throws Exception {
        Address a = toAddr(at);
        MemoryBlock b = mem.getBlock(a);
        if (b != null && !b.getStart().equals(a)) {
            mem.split(b, a);
        }
    }

    private void name(long at, String n, boolean exec) throws Exception {
        MemoryBlock b = mem.getBlock(toAddr(at));
        b.setName(n);
        b.setPermissions(true, false, exec);
    }

    // Crea solo le parti mancanti: il processore tc176x definisce gia' alcuni blocchi.
    private void ram(String n, long at, long size, boolean vol) throws Exception {
        AddressSet missing = new AddressSet(toAddr(at), toAddr(at + size - 1)).subtract(mem);
        for (AddressRange r : missing) {
            MemoryBlock b = mem.createUninitializedBlock(n, r.getMinAddress(), r.getLength(), false);
            b.setPermissions(true, true, false);
            b.setVolatile(vol);
        }
    }

    private void reg(String n, long value) throws Exception {
        Register r = currentProgram.getRegister(n);
        if (r == null) {
            println("Registro non trovato: " + n);
            return;
        }
        long[][] code = { { 0x80040000L, 0x801FFFFFL }, { 0x80880000L, 0x808FFFFFL } };
        for (long[] c : code) {
            currentProgram.getProgramContext().setValue(r, toAddr(c[0]), toAddr(c[1]),
                BigInteger.valueOf(value));
        }
    }

    @Override
    public void run() throws Exception {
        mem = currentProgram.getMemory();
        MemoryBlock flash = mem.getBlock(toAddr(0x80000000L));
        if (flash == null || flash.getStart().getOffset() != 0x80000000L ||
            flash.getSize() != 0x400000L) {
            printerr("Serve il dump da 4 MB appena importato, un solo blocco a base 0x80000000");
            return;
        }

        // La seconda meta' del file sta a 0x80800000; l'ultimo MB del dump e' vuoto.
        cut(0x80200000L);
        cut(0x80300000L);
        mem.removeBlock(mem.getBlock(toAddr(0x80300000L)), monitor);
        mem.moveBlock(mem.getBlock(toAddr(0x80200000L)), toAddr(0x80800000L), monitor);

        // Alias non-cached della flash
        mem.createByteMappedBlock("PF0_nc", toAddr(0xA0000000L), toAddr(0x80000000L), 0x200000L, false);
        mem.createByteMappedBlock("PF1_nc", toAddr(0xA0800000L), toAddr(0x80800000L), 0x100000L, false);

        cut(0x8001C000L);
        cut(0x80040000L);
        cut(0x80140000L);
        cut(0x80880000L);
        name(0x80000000L, "SBOOT", true);
        name(0x8001C000L, "CBOOT", true);
        name(0x80040000L, "ASW1", true);
        name(0x80140000L, "ASW2", true);
        name(0x80800000L, "CAL", false);
        name(0x80880000L, "ASW3", true);

        ram("PSPR", 0xC0000000L, 0x8000L, false);
        ram("DSPR", 0xD0000000L, 0x20000L, false);
        mem.getBlock(toAddr(0xD0000000L)).setVolatile(false);
        ram("SFR", 0xF0000000L, 0x100000L, true);

        // Valori letti dal codice di avvio dell'ASW (0x808F0DE0)
        reg("a0", 0xD0018000L);
        reg("a1", 0xA0808000L);
        reg("a8", 0x80048800L);
        reg("a9", 0xD000C000L);

        addEntryPoint(toAddr(0x80000000L));
        disassemble(toAddr(0x80000000L));
        addEntryPoint(toAddr(0x8001CAE8L));
        disassemble(toAddr(0x8001CAE8L));
        disassemble(toAddr(0x808F0DE0L));
        println("Simos 18.1: configurazione completata. Ora avvia Analysis > Auto Analyze.");
    }
}
