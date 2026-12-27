# Homebrew Formula template for DiskSage.
# After cutting a GitHub Release tag (e.g. v0.1.0), update `sha256` from the
# release's SHA256SUMS.txt, then host in `johnathonstarkwill-jpg/homebrew-tap`
# (install via `brew install johnathonstarkwill-jpg/tap/disksage`).
class Disksage < Formula
  desc "Safe disk scanner, AI/dev cleaner, and stdio MCP server for macOS"
  homepage "https://github.com/johnathonstarkwill-jpg/disksage"
  url "https://github.com/johnathonstarkwill-jpg/disksage/releases/download/v0.1.0/disksage-v0.1.0-universal-apple-darwin.tar.gz"
  sha256 "REPLACE_WITH_SHA256_FROM_RELEASE_SHA256SUMS"
  license "MIT"

  def install
    bin.install "disksage"
  end

  def caveats
    <<~EOS
      Run `disksage doctor` to check macOS Full Disk Access (TCC) status and
      print one-line MCP setup snippets for Claude Code, Cursor, Antigravity, or Codex.
    EOS
  end

  test do
    assert_match "disksage", shell_output("#{bin}/disksage --version")
    json_out = shell_output("DISKSAGE_DATA_DIR=#{testpath}/data #{bin}/disksage doctor --json")
    assert_match "\"version\"", json_out
  end
end
