import std;
import transfer_s3 from "..";
import net;

fn law(index: i64, expected: bool, actual: bool, post: bool) {
    print(index, " ", if expected { 1 } else { 0 }, " ", if actual { 1 } else { 0 }, " ", if post { 1 } else { 0 });
}
fn main() {
    for i in 257 { var hash = transfer_s3::sha256("abc"); if i > 0 { let j = i - 1; hash[j / 8] ^= (1 << (j % 8)) as u8; }
        var out: u8[>..] = []; let ok = transfer_s3::confirm("abc", hash, out); law(i, i == 0, ok, if ok { out[..] == "abc" } else { out.len == 0 }); }
}
