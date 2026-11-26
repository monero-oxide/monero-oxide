//! Builds the generators within the Constant Reference String for Bulletproofs(+) at compile-time,
//! allowing apps to solely deserialize them (without having to calculate them).

use std::{
  io::Write as _,
  env,
  path::Path,
  fs::{File, remove_file},
};

#[cfg(feature = "compile-time-generators")]
fn generators(prefix: &'static str, path: &str) {
  use curve25519_dalek::EdwardsPoint;

  use monero_bulletproofs_generators::bulletproofs_generators;

  fn serialize(generators_string: &mut String, points: &[EdwardsPoint]) {
    for generator in points {
      generators_string.extend(format!("{:?},", generator.compress().to_bytes()).chars());
    }
  }

  let generators = bulletproofs_generators(prefix.as_bytes());
  let generators_len = generators.G.len();
  assert_eq!(generators_len, generators.H.len());
  #[allow(non_snake_case)]
  let mut G_str = String::new();
  serialize(&mut G_str, &generators.G);
  #[allow(non_snake_case)]
  let mut H_str = String::new();
  serialize(&mut H_str, &generators.H);

  let path = Path::new(&env::var("OUT_DIR").expect("cargo didn't set $OUT_DIR")).join(path);
  let _ = remove_file(&path);
  File::create(&path)
    .expect("failed to create file in $OUT_DIR")
    .write_all(
      format!(
        "
          pub(crate) static GENERATORS: LazyLock<Generators> = LazyLock::new(|| Generators {{
            G: {{
              static G: &[[u8; 32]] = &[{G_str}];
              let mut vec = std_shims::vec::Vec::with_capacity({generators_len});
              for generator in G {{
                vec.push(
                  curve25519_dalek::edwards::CompressedEdwardsY(*generator)
                    .decompress()
                    .expect(\"generator from build script wasn't on-curve\")
                );
              }}
              vec
            }},
            H: {{
              static H: &[[u8; 32]] = &[{H_str}];
              let mut vec = std_shims::vec::Vec::with_capacity({generators_len});
              for generator in H {{
                vec.push(
                  curve25519_dalek::edwards::CompressedEdwardsY(*generator)
                    .decompress()
                    .expect(\"generator from build script wasn't on-curve\")
                );
              }}
              vec
            }},
          }});
        ",
      )
      .as_bytes(),
    )
    .expect("couldn't write generated source code to file on disk");
}

#[cfg(not(feature = "compile-time-generators"))]
fn generators(prefix: &'static str, path: &str) {
  let path = Path::new(&env::var("OUT_DIR").expect("cargo didn't set $OUT_DIR")).join(path);
  let _ = remove_file(&path);
  File::create(&path)
    .expect("failed to create file in $OUT_DIR")
    .write_all(
      format!(
        r#"
        pub(crate) static GENERATORS: LazyLock<Generators> = LazyLock::new(|| {{
          monero_bulletproofs_generators::bulletproofs_generators(b"{prefix}")
        }});
      "#,
      )
      .as_bytes(),
    )
    .expect("couldn't write generated source code to file on disk");
}

fn main() {
  println!("cargo:rerun-if-changed=build.rs");

  generators("bulletproof", "generators.rs");
  generators("bulletproof_plus", "generators_plus.rs");
}
