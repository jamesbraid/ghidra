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
package ghidra.app.util.bin.format.elf.extend;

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
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Program;
import ghidra.test.AbstractGhidraHeadlessIntegrationTest;

/**
 * Imports a hand-built MIPS ELF with no section headers whose options segment is immediately
 * followed by the separate register info segment.
 */
public class MIPS_ElfExtensionTest extends AbstractGhidraHeadlessIntegrationTest {

	private static final long IMAGE_BASE = 0x400000;

	private static final int OPTIONS_OFFSET = 0x100;
	private static final int OPTIONS_SIZE = 32; // ODK_REGINFO header (8) + register info (24)
	private static final int REGINFO_OFFSET = OPTIONS_OFFSET + OPTIONS_SIZE;
	private static final int REGINFO_SIZE = 24;

	private static final int PT_LOAD = 1;
	private static final int PT_MIPS_REGINFO = 0x70000000;
	private static final int PT_MIPS_OPTIONS = 0x70000002;

	private static byte[] buildElf() {
		ByteBuffer buf = ByteBuffer.allocate(REGINFO_OFFSET + REGINFO_SIZE)
				.order(ByteOrder.BIG_ENDIAN);

		buf.put(new byte[] { 0x7f, 'E', 'L', 'F', 1 /* 32-bit */, 2 /* MSB */, 1 });
		buf.position(16);
		buf.putShort((short) 2); // ET_EXEC
		buf.putShort((short) 8); // EM_MIPS
		buf.putInt(1); // EV_CURRENT
		buf.putInt((int) IMAGE_BASE); // e_entry
		buf.putInt(0x34); // e_phoff
		buf.putInt(0); // e_shoff
		buf.putInt(1); // e_flags
		buf.putShort((short) 52); // e_ehsize
		buf.putShort((short) 32); // e_phentsize
		buf.putShort((short) 3); // e_phnum
		buf.putShort((short) 40); // e_shentsize
		buf.putShort((short) 0); // e_shnum
		buf.putShort((short) 0); // e_shstrndx

		putPhdr(buf, 0x34, PT_LOAD, 0, buf.capacity(), 5);
		putPhdr(buf, 0x54, PT_MIPS_OPTIONS, OPTIONS_OFFSET, OPTIONS_SIZE, 4);
		putPhdr(buf, 0x74, PT_MIPS_REGINFO, REGINFO_OFFSET, REGINFO_SIZE, 4);

		// One ODK_REGINFO option that fills the options segment: no ODK_NULL terminator
		buf.position(OPTIONS_OFFSET);
		buf.put((byte) 1).put((byte) OPTIONS_SIZE).putShort((short) 0).putInt(0);
		putRegInfo(buf);
		putRegInfo(buf);
		return buf.array();
	}

	private static void putRegInfo(ByteBuffer buf) {
		buf.putInt(0xf3fffffe); // ri_gprmask, first byte is not zero
		buf.putInt(0).putInt(0).putInt(0).putInt(0); // ri_cprmask
		buf.putInt(0x410000); // ri_gp_value
	}

	private static void putPhdr(ByteBuffer buf, int at, int type, int offset, int size,
			int flags) {
		buf.position(at);
		buf.putInt(type);
		buf.putInt(offset);
		buf.putInt((int) IMAGE_BASE + offset);
		buf.putInt((int) IMAGE_BASE + offset);
		buf.putInt(size);
		buf.putInt(size);
		buf.putInt(flags);
		buf.putInt(4);
	}

	@Test
	public void testOptionsSegmentFollowedByRegInfoSegment() throws Exception {
		try (ByteProvider provider = new ByteArrayProvider("mips_options_test.elf", buildElf());
				LoadResults<Program> results = ProgramLoader.builder()
						.source(provider)
						.loaders(ElfLoader.class)
						.load()) {
			Program program = results.getPrimaryDomainObject(this);
			try {
				Address regInfo = program.getAddressFactory()
						.getDefaultAddressSpace()
						.getAddress(IMAGE_BASE + REGINFO_OFFSET);
				Data data = program.getListing().getDataAt(regInfo);
				assertNotNull(data);
				assertEquals("Elf32_RegInfo_MIPS", data.getDataType().getName());
			}
			finally {
				program.release(this);
			}
		}
	}
}
