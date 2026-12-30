class Dara < Formula
  desc "Fast, secure, modular terminal shell and theme framework for humans and AI agents"
  homepage "https://github.com/pouyapanahandeh/dara"
  license "MIT"
  head "https://github.com/pouyapanahandeh/dara.git", branch: "main"

  depends_on "sqlite"

  def install
    system "make", "CXX=#{ENV.cxx}", "all"
    bin.install "build/dara"
    (share/"dara").install "builtins"
  end

  test do
    output = shell_output("#{bin}/dara doctor --json")
    assert_match '"version":"0.1.0"', output
    assert_match '"history_db_open":true', output
  end
end
