# Homebrew Formula for DiskSage v0.1.0 (macOS Universal arm64 + x86_64).
# Install directly via:
#   brew install https://raw.githubusercontent.com/johnathonstarkwill-jpg/disksage/main/Formula/disksage.rb
# Or host in `johnathonstarkwill-jpg/homebrew-tap` for `brew install johnathonstarkwill-jpg/tap/disksage`.
class Disksage < Formula
  desc "Safe disk scanner, AI/dev cleaner, and stdio MCP server for macOS"
  homepage "https://github.com/johnathonstarkwill-jpg/disksage"
  url "https://github.com/johnathonstarkwill-jpg/disksage/releases/download/v0.1.0/disksage-v0.1.0-universal-apple-darwin.tar.gz"
  sha256 "d30f7feee7d3b0b10652e06e84468c61fb999930d538f59fb06206dbc47124a8"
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
