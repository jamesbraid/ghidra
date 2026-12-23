/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.elf.relocation;

import static org.junit.Assert.*;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;

import org.junit.Test;

import ghidra.app.util.bin.ByteArrayProvider;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.importer.ProgramLoader;
import ghidra.app.util.opinion.ElfLoader;
import ghidra.app.util.opinion.LoadResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

/**
 * Imports a hand-built 32-bit big-endian MIPS shared object whose table of code addresses
 * carries R_MIPS_REL32 dynamic relocations, as a link editor emits for a switch table.
 */
public class MIPS_ElfRelocationHandlerTest extends AbstractGhidraHeadlessIntegrationTest {

	private static final long BASE = 0x10000;

	private static final int TEXT = 0x80; // 4 words
	private static final int TABLE = 0x90; // 2 words, relocated
	private static final int GOT = 0x98; // 2 local words
	private static final int DYNSYM = 0xa0; // null, .text section symbol and a function
	private static final int DYNSTR = 0xd0;
	private static final int REL = 0xd4; // 3 entries
	private static final int DYNAMIC = 0xf0; // 13 entries
	private static final int SHSTRTAB = 0x158;
	private static final int SHDRS = 0x1a0; // 9 headers
	private static final int SIZE = SHDRS + 9 * 40;

	private static final String SHSTR = "\0.text\0.rodata\0.got\0.dynsym\0.dynstr\0.rel.dyn\0" +
		".dynamic\0.shstrtab\0";

	/**
	 * Build the shared object.
	 * @param relocSymbol symbol index the table relocations name: 0 (none), 1 (.text section
	 *            symbol) or 2 (a defined function covering .text)
	 * @param word0 stored word of the first table entry
	 * @param word1 stored word of the second table entry
	 */
	private static byte[] buildElf(int relocSymbol, int word0, int word1) {
		ByteBuffer buf = ByteBuffer.allocate(SIZE).order(ByteOrder.BIG_ENDIAN);

		buf.put(new byte[] { 0x7f, 'E', 'L', 'F', 1 /* 32-bit */, 2 /* MSB */, 1 /* version */ });
		buf.position(16);
		buf.putShort((short) 3); // ET_DYN
		buf.putShort((short) 8); // EM_MIPS
		buf.putInt(1); // EV_CURRENT
		buf.putInt(0); // e_entry
		buf.putInt(0x34); // e_phoff
		buf.putInt(SHDRS); // e_shoff
		buf.putInt(0x7); // EF_MIPS_NOREORDER | EF_MIPS_PIC | EF_MIPS_CPIC
		buf.putShort((short) 52); // e_ehsize
		buf.putShort((short) 32); // e_phentsize
		buf.putShort((short) 2); // e_phnum
		buf.putShort((short) 40); // e_shentsize
		buf.putShort((short) 9); // e_shnum
		buf.putShort((short) 8); // e_shstrndx

		putPhdr(buf, 0x34, 1, 0, SHSTRTAB, 7); // PT_LOAD
		putPhdr(buf, 0x54, 2, DYNAMIC, 13 * 8, 6); // PT_DYNAMIC

		buf.position(TEXT);
		buf.putInt(0x03e00008).putInt(0x24020001); // jr ra; li v0,1
		buf.putInt(0x03e00008).putInt(0x24020002); // jr ra; li v0,2

		buf.position(TABLE);
		buf.putInt(word0).putInt(word1);

		buf.position(GOT);
		buf.putInt(0).putInt(0x80000000);

		buf.position(DYNSYM + 16);
		buf.putInt(0); // st_name
		buf.putInt((int) BASE + TEXT); // st_value
		buf.putInt(16); // st_size
		buf.put((byte) 0x03); // STB_LOCAL, STT_SECTION
		buf.put((byte) 0);
		buf.putShort((short) 1); // .text

		buf.position(DYNSYM + 32);
		buf.putInt(0); // st_name
		buf.putInt((int) BASE + TEXT); // st_value
		buf.putInt(16); // st_size
		buf.put((byte) 0x12); // STB_GLOBAL, STT_FUNC
		buf.put((byte) 0);
		buf.putShort((short) 1); // .text

		buf.position(REL + 8);
		buf.putInt((int) BASE + TABLE).putInt((relocSymbol << 8) | 3); // R_MIPS_REL32
		buf.putInt((int) BASE + TABLE + 4).putInt((relocSymbol << 8) | 3);

		buf.position(DYNAMIC);
		putDyn(buf, 5, BASE + DYNSTR); // DT_STRTAB
		putDyn(buf, 6, BASE + DYNSYM); // DT_SYMTAB
		putDyn(buf, 10, 1); // DT_STRSZ
		putDyn(buf, 11, 16); // DT_SYMENT
		putDyn(buf, 17, BASE + REL); // DT_REL
		putDyn(buf, 18, 3 * 8); // DT_RELSZ
		putDyn(buf, 19, 8); // DT_RELENT
		putDyn(buf, 3, BASE + GOT); // DT_PLTGOT
		putDyn(buf, 0x70000006, BASE); // DT_MIPS_BASE_ADDRESS
		putDyn(buf, 0x7000000a, 2); // DT_MIPS_LOCAL_GOTNO
		putDyn(buf, 0x70000011, 3); // DT_MIPS_SYMTABNO
		putDyn(buf, 0x70000013, 2); // DT_MIPS_GOTSYM
		putDyn(buf, 0, 0); // DT_NULL

		buf.position(SHSTRTAB);
		buf.put(SHSTR.getBytes());

		buf.position(SHDRS + 40);
		putShdr(buf, ".text", 1, 6, TEXT, 16, 0, 0, 4, 0);
		putShdr(buf, ".rodata", 1, 3, TABLE, 8, 0, 0, 4, 0);
		putShdr(buf, ".got", 1, 0x10000003, GOT, 8, 0, 0, 4, 4);
		putShdr(buf, ".dynsym", 11, 2, DYNSYM, 48, 5, 2, 4, 16);
		putShdr(buf, ".dynstr", 3, 2, DYNSTR, 1, 0, 0, 1, 0);
		putShdr(buf, ".rel.dyn", 9, 2, REL, 3 * 8, 4, 0, 4, 8);
		putShdr(buf, ".dynamic", 6, 3, DYNAMIC, 13 * 8, 5, 0, 4, 8);
		putShdrAt(buf, SHSTR.indexOf(".shstrtab"), 3, 0, 0, SHSTRTAB, SHSTR.length(), 0, 0, 1,
			0);
		return buf.array();
	}

	private static void putPhdr(ByteBuffer buf, int at, int type, int offset, int size,
			int flags) {
		buf.position(at);
		buf.putInt(type);
		buf.putInt(offset);
		buf.putInt((int) BASE + offset);
		buf.putInt((int) BASE + offset);
		buf.putInt(size);
		buf.putInt(size);
		buf.putInt(flags);
		buf.putInt(type == 1 ? 0x1000 : 4);
	}

	private static void putShdr(ByteBuffer buf, String name, int type, int flags, int offset,
			int size, int link, int info, int align, int entsize) {
		putShdrAt(buf, SHSTR.indexOf(name + "\0"), type, flags, BASE + offset, offset, size,
			link, info, align, entsize);
	}

	private static void putShdrAt(ByteBuffer buf, int name, int type, int flags, long addr,
			int offset, int size, int link, int info, int align, int entsize) {
		buf.putInt(name);
		buf.putInt(type);
		buf.putInt(flags);
		buf.putInt((int) addr);
		buf.putInt(offset);
		buf.putInt(size);
		buf.putInt(link);
		buf.putInt(info);
		buf.putInt(align);
		buf.putInt(entsize);
	}

	private static void putDyn(ByteBuffer buf, long tag, long value) {
		buf.putInt((int) tag);
		buf.putInt((int) value);
	}

	private int[] loadTable(byte[] elf) throws Exception {
		// The provider needs a name: the loader compares it with the names of external libraries
		try (ByteProvider provider = new ByteArrayProvider("mips_rel32_test.so", elf);
				LoadResults<Program> results = ProgramLoader.builder()
						.source(provider)
						.loaders(ElfLoader.class)
						.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				Address table = program.getAddressFactory()
						.getDefaultAddressSpace()
						.getAddress(BASE + TABLE);
				return new int[] { program.getMemory().getInt(table),
					program.getMemory().getInt(table.add(4)) };
			}
			finally {
				program.release(this);
			}
		}
	}

	private static final int FINAL0 = (int) BASE + TEXT;
	private static final int FINAL1 = (int) BASE + TEXT + 8;

	@Test
	public void testRel32AgainstSectionSymbolKeepsStoredAddress() throws Exception {
		int[] table = loadTable(buildElf(1, FINAL0, FINAL1));
		assertEquals(FINAL0, table[0]);
		assertEquals(FINAL1, table[1]);
	}

	@Test
	public void testRel32WithoutSymbolKeepsStoredAddress() throws Exception {
		int[] table = loadTable(buildElf(0, FINAL0, FINAL1));
		assertEquals(FINAL0, table[0]);
		assertEquals(FINAL1, table[1]);
	}

	@Test
	public void testRel32AgainstDefinedSymbolKeepsStoredAddress() throws Exception {
		// SGI link editors store the symbol's address in the word
		int[] table = loadTable(buildElf(2, FINAL0, FINAL1));
		assertEquals(FINAL0, table[0]);
		assertEquals(FINAL1, table[1]);
	}

	@Test
	public void testRel32AgainstDefinedSymbolAddsStoredAddend() throws Exception {
		// GNU ld for Linux stores only the addend
		int[] table = loadTable(buildElf(2, 0, 8));
		assertEquals(FINAL0, table[0]);
		assertEquals(FINAL1, table[1]);
	}
}
