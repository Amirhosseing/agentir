class Agentir < Formula
  desc "Offline DFIR and evidence reconstruction for AI coding agents"
  homepage "https://github.com/Amirhosseing/agentir"
  version "0.7.0"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.7.0/agentir_0.7.0_darwin_arm64.tar.gz"
      sha256 "487c9834ca37090a4f318e36ecbf9e8f4e80e614158f66e926d96bea8efaa653"
    else
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.7.0/agentir_0.7.0_darwin_amd64.tar.gz"
      sha256 "232295fcb7a57da888588841e3b1729e36f50901f5442cbf160941e7a1b41ec3"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.7.0/agentir_0.7.0_linux_arm64.tar.gz"
      sha256 "15c819d3b639c2845e42a51f47257b5ef429f11724ed389c85b1dceb44df27df"
    else
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.7.0/agentir_0.7.0_linux_amd64.tar.gz"
      sha256 "ffcbeff65d826e5a4f3e83cb96a733a86667d052a2e326db9967dc128aa6b88c"
    end
  end

  def install
    bin.install Dir["*/agentir"].first => "agentir"
  end

  test do
    assert_match "agentir 0.7.0", shell_output("#{bin}/agentir version")
  end
end
