// Unit assertions for clientKey(). Run: node --experimental-strip-types packages/otp/test/clientkey.test.mjs
import { clientKey } from "../src/clientkey.ts";

let fail = 0;
const eq = (name, a, b) => {
  if (a === b) console.log(`PASS clientKey ${name} (${a})`);
  else { console.log(`FAIL clientKey ${name} (got ${a}, want ${b})`); fail = 1; }
};
const ne = (name, a, b) => {
  if (a !== b) console.log(`PASS clientKey ${name} (${a} != ${b})`);
  else { console.log(`FAIL clientKey ${name} (both ${a})`); fail = 1; }
};

eq("same /64 (::1 vs ffff::9)", clientKey("2001:db8:1:2::1"), clientKey("2001:db8:1:2:ffff::9"));
ne("different /64", clientKey("2001:db8:1:2::1"), clientKey("2001:db8:1:3::1"));
eq("compressed == uncompressed", clientKey("2001:db8:1:2::1"), clientKey("2001:0db8:0001:0002:0000:0000:0000:0001"));
eq("case-insensitive", clientKey("2001:DB8:1:2::1"), clientKey("2001:db8:1:2::1"));
eq("zero-compression inside prefix", clientKey("2001:db8::5:1"), clientKey("2001:db8:0:0:9::1"));
eq("v4-mapped == v4", clientKey("::ffff:1.2.3.4"), clientKey("1.2.3.4"));
eq("v4-mapped hex form == v4", clientKey("::ffff:102:304"), "1.2.3.4");
eq("v4 is full address", clientKey("1.2.3.4"), "1.2.3.4");
ne("v4 neighbours differ", clientKey("1.2.3.4"), clientKey("1.2.3.5"));
for (const g of ["", "garbage", "1.2.3", "999.1.1.1", "2001:db8::1::2", "1:2:3:4:5:6:7:8:9", "12345::1", undefined, null]) {
  eq(`garbage ${JSON.stringify(g)}`, clientKey(g), "local");
}
eq("local stays local", clientKey("local"), "local");
console.log(fail ? "SOME FAILED" : "ALL PASS");
process.exit(fail);
