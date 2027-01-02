# Homebrew Formula for Sea-Otter
# Canonical copy lives in the tap repo: yourwayai/homebrew-tap/Formula/sea-otter.rb
# Install: brew install yourwayai/tap/sea-otter
# To cut a new release:
#   1. Fetch the PyPI sdist URL + sha256 for the new version:
#      curl -fsSL https://pypi.org/pypi/sea-otter-cli/<version>/json
#   2. Update `url` / `sha256` below (keep the hashed files.pythonhosted.org URL),
#      and refresh the PyYAML resource if the dependency pin changes.
class SeaOtter < Formula
  include Language::Python::Virtualenv

  desc "Fine-grained cleanup & telemetry tool for AI coding IDEs and CLI agents"
  homepage "https://sea-otter.dev.tc/"
  url "https://files.pythonhosted.org/packages/9d/9c/bcd4f7488bf7f248505b0219feffa528459b7f1a5e9d1713a23a01bc32b2/sea_otter_cli-1.0.1.tar.gz"
  sha256 "e057ea8006333b8310132e489221376cd8ea7020607aafe6ae2f1f4c89dec41d"
  license "MIT"

  depends_on "python@3.11"

  resource "PyYAML" do
    url "https://files.pythonhosted.org/packages/54/ed/79a089b6be93607fa5cdaedf301d7dfb23af5f25c398d5ead2525b063e17/pyyaml-6.0.2.tar.gz"
    sha256 "d584d9ec91ad65861cc08d42e834324ef890a082e591037abe114850ff7bbc3e"
  end

  def install
    virtualenv_install_with_resources
  end

  test do
    assert_match "Rule Schema v1.2", shell_output("#{bin}/sea-otter rules validate")
    assert_path_exists bin/"sea-otter-mcp"

    init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
    output = pipe_output(bin/"sea-otter-mcp", "#{init}\n", 0)
    assert_match '"name": "sea-otter-mcp"', output
  end
end
