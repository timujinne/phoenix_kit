defmodule PhoenixKitWeb.Live.Settings.ApiModulesTest do
  @moduledoc """
  Settings -> API: the per-module switches.

  Every module that declares API tools has a switch. Off adds the module's key to
  `api_disabled_modules` (kept as the same newline-separated list), and
  `PhoenixKit.API.Registry` then withholds the module's tools. The event names the module
  by key and the state it wants; the server checks both again, and re-reads the person's
  rights first, like every other event of the page.
  """
  use PhoenixKitWeb.ConnCase, async: false

  alias PhoenixKit.Activity
  alias PhoenixKit.API.Config
  alias PhoenixKit.API.KeyTestSupport
  alias PhoenixKit.API.Registry
  alias PhoenixKit.Settings
  alias PhoenixKit.Settings.Setting
  alias PhoenixKit.Users.Auth.Scope
  alias PhoenixKit.Users.Auth.User
  alias PhoenixKit.Users.Permissions
  alias PhoenixKit.Users.RolePermission
  alias PhoenixKit.Users.Roles
  alias PhoenixKit.Utils.Routes

  @path Routes.path("/admin/settings/api")
  @row "#api-module-row-apikeytest"
  @switch "#api-module-switch-apikeytest"

  # The test repo, except that the read or the write of `api_disabled_modules` can be made to
  # fail on demand (`:persistent_term` key `{FlakyRepo, :mode}`: `:read_fails`, `:write_fails`).
  defmodule FlakyRepo do
    @moduledoc false
    @real PhoenixKit.Test.Repo
    @key "api_disabled_modules"
    @wrapped [get_by: 2, get_by: 3, insert: 1, insert: 2, update: 1, update: 2]

    for {name, arity} <- @real.__info__(:functions), {name, arity} not in @wrapped do
      args = Macro.generate_arguments(arity, __MODULE__)

      def unquote(name)(unquote_splicing(args)),
        do: apply(@real, unquote(name), [unquote_splicing(args)])
    end

    def get_by(schema, clauses, opts \\ []) do
      if mode() == :read_fails and clauses == [key: @key],
        do: raise(DBConnection.ConnectionError, message: "database unavailable")

      @real.get_by(schema, clauses, opts)
    end

    def insert(changeset, opts \\ []), do: write(:insert, changeset, opts)
    def update(changeset, opts \\ []), do: write(:update, changeset, opts)

    defp write(fun, %Ecto.Changeset{} = changeset, opts) do
      if mode() == :write_fails and Ecto.Changeset.get_field(changeset, :key) == @key do
        {:error, Ecto.Changeset.add_error(changeset, :value, "write failed")}
      else
        apply(@real, fun, [changeset, opts])
      end
    end

    defp write(fun, other, opts), do: apply(@real, fun, [other, opts])

    defp mode, do: :persistent_term.get({__MODULE__, :mode}, nil)
  end

  setup %{conn: conn} do
    KeyTestSupport.register_fake_module!()

    {admin, _token} = create_admin_user()
    role = Roles.get_role_by_name("Admin")
    {:ok, _} = Permissions.grant_permission(role.uuid, "api")

    %{conn: log_in_user(conn, admin), admin: admin}
  end

  defp tool_names, do: Enum.map(Registry.all_tools(), & &1.name)

  # Swaps the repo for the flaky one until `repair!/0` or the end of the test. Other settings
  # reads (the registry's) treat a repo that is not a running process as unavailable, so
  # a test looks at the registry only after repairing it.
  defp break!(mode) do
    :persistent_term.put({FlakyRepo, :previous}, Application.get_env(:phoenix_kit, :repo))
    :persistent_term.put({FlakyRepo, :mode}, mode)
    Application.put_env(:phoenix_kit, :repo, FlakyRepo)
    on_exit(&repair!/0)
  end

  defp repair! do
    case :persistent_term.get({FlakyRepo, :previous}, nil) do
      nil -> :ok
      previous -> Application.put_env(:phoenix_kit, :repo, previous)
    end

    :persistent_term.erase({FlakyRepo, :previous})
    :persistent_term.erase({FlakyRepo, :mode})
    :ok
  end

  defp stored_modules, do: Repo.get_by(Setting, key: "api_disabled_modules")

  defp page_assigns(view), do: :sys.get_state(view.pid).socket.assigns

  defp changed_settings(admin) do
    Activity.list(action: "setting.changed", actor_uuid: admin.uuid).entries
    |> Enum.map(& &1.metadata["key"])
  end

  # The page's scope is captured at mount; a plain delete sends no PubSub message,
  # so the page does not hear of it: the window the server-side re-check is for.
  defp drop_api_silently! do
    role = Roles.get_role_by_name("Admin")

    {1, _} =
      Repo.delete_all(
        from(rp in RolePermission, where: rp.role_uuid == ^role.uuid and rp.module_key == "api")
      )

    :ok
  end

  test "the card lists the module with its switch on, as every module is on by default", %{
    conn: conn
  } do
    {:ok, view, _html} = live(conn, @path)

    assert has_element?(view, "#api-modules-card")
    assert has_element?(view, @row)
    assert has_element?(view, ~s(#{@switch}[phx-click="set_module_api"][checked]))
    assert "apikeytest.list_things" in tool_names()
  end

  test "the switch turns the module's tools off and on again, with the admin in the history", %{
    conn: conn,
    admin: admin
  } do
    {:ok, view, _html} = live(conn, @path)
    switch = element(view, @switch)

    render_click(switch)
    assert Config.disabled_modules() == ["apikeytest"]
    refute Enum.any?(tool_names(), &String.starts_with?(&1, "apikeytest."))
    refute has_element?(view, "#{@switch}[checked]")
    assert {:ok, _tool} = Registry.find("system.get_identity", :admin)

    render_click(switch)
    assert Config.disabled_modules() == []
    assert "apikeytest.list_things" in tool_names()
    assert has_element?(view, "#{@switch}[checked]")

    assert changed_settings(admin) == ["api_disabled_modules", "api_disabled_modules"]
  end

  test "only this module's key changes: keys of modules that are not installed stay", %{
    conn: conn
  } do
    {:ok, _} = Settings.update_setting("api_disabled_modules", "gone_module")
    {:ok, view, _html} = live(conn, @path)

    refute has_element?(view, "#api-module-row-gone_module")
    element(view, @switch) |> render_click()
    assert Config.disabled_modules() == ["gone_module", "apikeytest"]

    element(view, @switch) |> render_click()
    assert Config.disabled_modules() == ["gone_module"]
  end

  test "asking for the state the module is already in changes and logs nothing", %{
    conn: conn,
    admin: admin
  } do
    {:ok, view, _html} = live(conn, @path)

    # Already on: no setting row is made for nothing.
    html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "on"})
    refute html =~ "could not be saved"
    assert Settings.get_setting("api_disabled_modules") == nil
    assert changed_settings(admin) == []

    render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})
    render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})
    assert Config.disabled_modules() == ["apikeytest"]
    assert changed_settings(admin) == ["api_disabled_modules"]

    render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "on"})
    render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "on"})
    assert Config.disabled_modules() == []
    assert changed_settings(admin) == ["api_disabled_modules", "api_disabled_modules"]
  end

  test "each switch is labelled with its module's name", %{conn: conn} do
    {:ok, view, _html} = live(conn, @path)

    assert has_element?(view, ~s(#{@switch}[aria-label="API key test module"]))
  end

  test "a stale settings cache cannot undo another node's change", %{conn: conn} do
    KeyTestSupport.start_cache_registry!()
    start_supervised!({PhoenixKit.Cache, name: :settings})
    {:ok, _} = Settings.update_setting("api_disabled_modules", "gone_module")
    {:ok, view, _html} = live(conn, @path)

    # Another node changes the list and this node's cache does not hear of it.
    Repo.update_all(from(s in Setting, where: s.key == "api_disabled_modules"),
      set: [value: "gone_module\nother_module"]
    )

    assert Config.disabled_modules() == ["gone_module"]

    render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

    assert stored_modules().value == "gone_module\nother_module\napikeytest"
  end

  describe "a switch that cannot be saved" do
    test "a list that cannot be read: an error, and nothing is written", %{
      conn: conn,
      admin: admin
    } do
      {:ok, view, _html} = live(conn, @path)
      break!(:read_fails)

      html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

      repair!()

      assert html =~ "The switch could not be saved."
      refute html =~ "The module&#39;s API setting was saved."
      assert stored_modules() == nil
      assert changed_settings(admin) == []
    end

    test "a write that fails on a first switch: an error, and no row", %{conn: conn, admin: admin} do
      {:ok, view, _html} = live(conn, @path)
      break!(:write_fails)

      html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

      repair!()

      assert html =~ "The switch could not be saved."
      refute html =~ "The module&#39;s API setting was saved."
      assert stored_modules() == nil
      assert changed_settings(admin) == []
    end

    test "a write that fails on an existing list: an error, and the list is as it was", %{
      conn: conn,
      admin: admin
    } do
      {:ok, _} = Settings.update_setting("api_disabled_modules", "gone_module")
      {:ok, view, _html} = live(conn, @path)
      break!(:write_fails)

      html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

      repair!()

      assert html =~ "The switch could not be saved."
      assert stored_modules().value == "gone_module"
      assert "apikeytest.list_things" in tool_names()
      assert changed_settings(admin) == []
    end
  end

  describe "forged input" do
    test "a module the page does not list is refused and writes nothing", %{
      conn: conn,
      admin: admin
    } do
      {:ok, view, _html} = live(conn, @path)

      # "evil" does not exist; "media" is a real module key that declares no tools.
      for key <- ["evil", "media", "", "system", "apikeytest\ngone"] do
        html = render_click(view, "set_module_api", %{"module" => key, "state" => "off"})

        assert html =~ "That action is not available.", inspect(key)
      end

      assert Settings.get_setting("api_disabled_modules") == nil
      assert Config.disabled_modules() == []
      assert changed_settings(admin) == []
    end

    test "a state other than on or off, and params of the wrong shape, write nothing", %{
      conn: conn
    } do
      {:ok, view, _html} = live(conn, @path)

      for params <- [
            %{"module" => "apikeytest", "state" => "maybe"},
            %{"module" => "apikeytest", "state" => true},
            %{"module" => "apikeytest"},
            %{"state" => "off"},
            %{"module" => ["apikeytest"], "state" => "off"},
            %{"module" => %{"a" => "b"}, "state" => "off"}
          ] do
        html = render_click(view, "set_module_api", params)
        assert html =~ "That action is not available.", inspect(params)
      end

      assert Config.disabled_modules() == []
      assert has_element?(view, "#api-settings-page")
    end
  end

  describe "rights are checked again on the server" do
    test "after the person lost api, the switch writes nothing", %{conn: conn, admin: admin} do
      {:ok, view, _html} = live(conn, @path)

      drop_api_silently!()
      # Not vacuous: the page has not heard of it, its scope still says api.
      assert Scope.can?(page_assigns(view).phoenix_kit_current_scope, "api")

      html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

      assert html =~ "You are not allowed to do that."
      assert Config.disabled_modules() == []
      assert "apikeytest.list_things" in tool_names()
      assert changed_settings(admin) == []
    end

    test "a person blocked while the page was open can do nothing", %{conn: conn, admin: admin} do
      {:ok, view, _html} = live(conn, @path)

      # A plain update: blocking through the context would also end the session
      # and close the page, which is not the window under test.
      {1, _} =
        Repo.update_all(from(u in User, where: u.uuid == ^admin.uuid), set: [is_active: false])

      html = render_click(view, "set_module_api", %{"module" => "apikeytest", "state" => "off"})

      assert html =~ "You are not allowed to do that."
      assert Config.disabled_modules() == []
    end
  end
end
