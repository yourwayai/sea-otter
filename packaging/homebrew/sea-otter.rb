# Homebrew Formula template for Sea-Otter
# Usage in a tap repo (e.g. yourwayai/homebrew-tap/Formula/sea-otter.rb):
#   1. Cut a release tag (e.g. v1.0.0) and compute tarball sha256:
#      curl -fsSL https://github.com/yourwayai/sea-otter/archive/refs/tags/v1.0.0.tar.gz | shasum -a 256
#   2. Fill `sha256` below and refresh python resources via:
#      brew update-python-resources Formula/sea-otter.rb
class SeaOtter < Formula
  include Language::Python::Virtualenv

  desc "Fine-grained cleanup & telemetry tool for AI coding IDEs and CLI agents"
  homepage "https://sea-otter.dev.tc/"
  url "https://github.com/yourwayai/sea-otter/archive/refs/tags/v1.0.0.tar.gz"
  sha256 "7c8b6b00f3a4e0844f9247008242511b4c728b868345470592a206ab98ff7ce4"
  license "MIT"

  depends_on "python@3.11"

  resource "PyYAML" do
    url "https://files.pythonhosted.org/packages/source/P/PyYAML/pyyaml-6.0.2.tar.gz"
    sha256 "d584d9ec91ad65861cc08d42e834324ef890a082e591037abe114850ff7bbc3e"
  end

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "Rule Schema v1.2", shell_output("#{bin}/sea-otter rules validate")
  end
end
