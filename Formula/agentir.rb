class Agentir < Formula
  desc "Offline DFIR and evidence reconstruction for AI coding agents"
  homepage "https://github.com/Amirhosseing/agentir"
  version "0.6.1"
  license "Apache-2.0"

  livecheck do
    url :stable
    strategy :github_latest
  end

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.6.1/agentir_0.6.1_darwin_arm64.tar.gz"
      sha256 "bc3204913bf55a58cfb16eea2edc3e45730b9c1be488baeae8aa170555a07c40"
    else
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.6.1/agentir_0.6.1_darwin_amd64.tar.gz"
      sha256 "4d6047a14255a906e7e11a2b2f7bab122e03c5e7c98e9219e1704a12fd2b7f17"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.6.1/agentir_0.6.1_linux_arm64.tar.gz"
      sha256 "aae1d4d43e0bc80193e301cb27770dd9e74a504be976cec207e74a7920f7b270"
    else
      url "https://github.com/Amirhosseing/agentir/releases/download/v0.6.1/agentir_0.6.1_linux_amd64.tar.gz"
      sha256 "9ca845ed3deeea52ecf2d95d44b4eddf58aaddb2cd97f354efeab29fcaab6c49"
    end
  end

  def install
    bin.install Dir["*/agentir"].first => "agentir"
  end

  test do
    assert_match "agentir 0.6.1", shell_output("#{bin}/agentir version")
  end
end
