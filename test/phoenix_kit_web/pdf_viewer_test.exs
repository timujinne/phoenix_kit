defmodule PhoenixKitWeb.PdfViewerTest do
  # Flips application env, so it runs alone.
  use ExUnit.Case, async: false

  import Phoenix.LiveViewTest

  alias PhoenixKitWeb.Components.Core.PreviewCard
  alias PhoenixKitWeb.PdfViewer

  @file_url "/file/0193a1b2-0000-7000-8000-000000000001/original/ab12?v=3"

  setup do
    previous = Application.fetch_env(:phoenix_kit, :pdf_viewer)

    on_exit(fn ->
      case previous do
        {:ok, value} -> Application.put_env(:phoenix_kit, :pdf_viewer, value)
        :error -> Application.delete_env(:phoenix_kit, :pdf_viewer)
      end
    end)
  end

  test "with PDF.js the frame loads the viewer with the file URL as its query parameter" do
    Application.put_env(:phoenix_kit, :pdf_viewer, :pdfjs)

    src = PdfViewer.frame_src(@file_url)

    assert "/_pdfjs/web/viewer.html?file=" <> encoded = src
    # Encoded whole, so the file URL's own `?` and `=` stay inside the parameter.
    refute encoded =~ "?"
    assert URI.decode_query("file=" <> encoded) == %{"file" => @file_url}
  end

  test "with the native viewer the frame loads the file itself" do
    Application.put_env(:phoenix_kit, :pdf_viewer, :native)

    assert PdfViewer.frame_src(@file_url) == @file_url
    refute PdfViewer.pdfjs?()
  end

  test ":auto follows whether the vendored viewer is installed" do
    Application.put_env(:phoenix_kit, :pdf_viewer, :auto)

    assert PdfViewer.pdfjs?() == PhoenixKitWeb.PdfViewerController.viewer_installed?()
  end

  test "core alone has no vendored viewer, so :auto keeps the browser's own" do
    Application.delete_env(:phoenix_kit, :pdf_viewer)

    # The catalogue app is not a dependency of core's own suite.
    refute PhoenixKitWeb.PdfViewerController.viewer_installed?()
    assert PdfViewer.frame_src(@file_url) == @file_url
  end

  test "a missing URL stays missing" do
    Application.put_env(:phoenix_kit, :pdf_viewer, :pdfjs)

    assert PdfViewer.frame_src(nil) == nil
  end

  describe "the preview card's PDF slide" do
    @pdf %{uuid: "pdf-1", name: "spec-sheet.pdf", size: 120_000, pdf?: true}

    test "loads the PDF.js viewer when it is used" do
      Application.put_env(:phoenix_kit, :pdf_viewer, :pdfjs)

      html = render_component(&PreviewCard.preview_card_body/1, %{files: [@pdf]})

      assert [src] =
               html
               |> LazyHTML.from_fragment()
               |> LazyHTML.query("iframe")
               |> LazyHTML.attribute("src")

      assert "/_pdfjs/web/viewer.html?file=" <> encoded = src
      # The kit's own file route (behind the URL prefix), never another origin.
      assert %{"file" => "/" <> _ = file} = URI.decode_query("file=" <> encoded)
      assert file =~ "/file/pdf-1/original/"
    end

    test "loads the file itself with the native viewer" do
      Application.put_env(:phoenix_kit, :pdf_viewer, :native)

      html = render_component(&PreviewCard.preview_card_body/1, %{files: [@pdf]})

      assert [src] =
               html
               |> LazyHTML.from_fragment()
               |> LazyHTML.query("iframe")
               |> LazyHTML.attribute("src")

      assert src =~ ~r{^/.*/file/pdf-1/original/|^/file/pdf-1/original/}
    end
  end
end
