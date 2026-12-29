# Source-build / HEAD formula template.
# On each tagged GitHub release, `.github/workflows/release.yml` runs
# `packaging/render_manifests.py` to publish a prebuilt binary `vard.rb`
# with verified SHA-256 checksums as a release asset.
class Vard < Formula
  desc "Zero-trust, fault-isolated programming language with compile-time capabilities"
  homepage "https://github.com/Sarthak702-droid/Vard"
  license any_of: ["MIT", "Apache-2.0"]
  head "https://github.com/Sarthak702-droid/Vard.git", branch: "main"

  depends_on "rust" => :build

  def install
    system "cargo", "install", *std_cargo_args
  end

  test do
    (testpath/"hello.vd").write <<~EOS
      fn main():
          terminal.print("hello vard")
    EOS
    assert_match "hello vard", shell_output("#{bin}/vard run #{testpath}/hello.vd")
  end
end
