defmodule PhoenixKitWeb.Components.Core.AudioRecorderDirectTest do
  @moduledoc """
  A page that renders the recorder as a direct `<.live_component>` passes only the
  attrs it knows of; the finish button must still render from its defaults.
  """
  use ExUnit.Case, async: true

  import Phoenix.LiveViewTest

  alias PhoenixKitWeb.Components.Core.AudioRecorder

  test "renders without send_label, send_icon and sending_label" do
    html =
      render_component(AudioRecorder,
        id: "direct",
        format: :wav_16k,
        max_seconds: 60,
        label: nil,
        busy: false,
        errors: :inline,
        target: nil,
        portal: false,
        start_button: true,
        upload: nil,
        class: nil
      )

    assert html =~ "data-recorder-send"
    assert html =~ "hero-paper-airplane"
  end

  test "a page's own finish button still wins" do
    html =
      render_component(AudioRecorder,
        id: "direct",
        format: :wav_16k,
        max_seconds: 60,
        label: nil,
        busy: false,
        errors: :inline,
        target: nil,
        portal: false,
        start_button: true,
        upload: nil,
        class: nil,
        send_label: "Attach",
        send_icon: "hero-paper-clip"
      )

    assert html =~ "Attach"
    assert html =~ "hero-paper-clip"
    refute html =~ "hero-paper-airplane"
  end
end
