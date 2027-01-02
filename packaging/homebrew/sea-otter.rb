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
    output = shell_output("#{bin}/sea-otter rules validate")
    assert_match "Rule Schema v1.2", output
    match = output.match(%r{(\d+)/(\d+)\s+条规则完全合规})
    assert match, "Missing validation summary in output: #{output}"
    assert_operator match[2].to_i, :>, 0
    assert_equal match[2], match[1]

    assert_path_exists bin/"sea-otter-mcp"

    init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}'
    mcp_output = pipe_output(bin/"sea-otter-mcp", "#{init}\n", 0)
    assert_match '"name": "sea-otter-mcp"', mcp_output
  end
end
