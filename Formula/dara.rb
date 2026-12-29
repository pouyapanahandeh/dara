class Dara < Formula
  desc "Fast, secure, modular terminal shell & theme engine for humans and AI agents"
  homepage "https://github.com/pouyapanahandeh/dara"
  url "https://github.com/pouyapanahandeh/dara/archive/refs/heads/main.tar.gz"
  version "0.1.0"
  license "MIT"
  head "https://github.com/pouyapanahandeh/dara.git", branch: "main"

  depends_on "sqlite"

  def install
    system "make", "all"
    bin.install "build/dara"
    (share/"dara").install "builtins"
  end

  test do
    output = shell_output("#{bin}/dara doctor --json")
    assert_match '"version":"0.1.0"', output
  end
end
