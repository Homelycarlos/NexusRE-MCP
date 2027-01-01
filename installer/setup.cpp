// NexusRE-MCP Windows installer.
//
// This exe owns everything that must happen before Python exists: unpacking the
// embedded project, getting uv, and building a private Python environment. It
// then hands over to `python -m core.manage`, which knows every AI assistant's
// config format and every RE tool's plugin folder.
//
// Double-click for the window, or script it:
//   NexusRE-Setup.exe --silent install|check|uninstall [--dir PATH]
//       [--clients detected|all|none] [--no-plugins] [--deep]

#include <windows.h>
#include <bcrypt.h>
#include <commctrl.h>
#include <shellapi.h>
#include <shlobj.h>
#include <urlmon.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using std::wstring;

static const wchar_t* UV_URL =
    L"https://github.com/astral-sh/uv/releases/download/0.11.12/uv-x86_64-pc-windows-msvc.zip";
static const char* UV_SHA256 = "e46956a6b088a0382101c797eef945c1b03826e629e968d434cf838d42d85b6b";
static const wchar_t* MARKER = L".nexusre-installed";  // only folders we created get deleted

struct Options {
    wstring action = L"install";
    fs::path dir;
    wstring clients = L"detected";
    bool plugins = true, deep = false, silent = false;
};

struct Error : std::runtime_error {
    explicit Error(const std::string& s) : std::runtime_error(s) {}
};

// ── Small helpers ───────────────────────────────────────────────────────────

static wstring widen(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

static std::string narrow(const wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), nullptr, 0, nullptr, nullptr);
    std::string s(n, 0);
    WideCharToMultiByte(CP_UTF8, 0, w.data(), (int)w.size(), s.data(), n, nullptr, nullptr);
    return s;
}

static wstring env(const wchar_t* name) {
    DWORD n = GetEnvironmentVariableW(name, nullptr, 0);
    if (!n) return {};
    wstring v(n, 0);
    v.resize(GetEnvironmentVariableW(name, v.data(), n));
    return v;
}

static wstring quote(const wstring& s) { return L"\"" + s + L"\""; }

static std::function<void(const std::string&)> g_log;
static HANDLE g_job;  // child processes die with us

static void log(const std::string& s) { g_log(s); }

// Run a program without a window, streaming its output to the log.
static DWORD run(const wstring& command, const fs::path& cwd, bool quiet = false) {
    SECURITY_ATTRIBUTES sa{sizeof sa, nullptr, TRUE};
    HANDLE rd, wr;
    if (!CreatePipe(&rd, &wr, &sa, 0)) throw Error("could not create a pipe");
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    HANDLE nul = CreateFileW(L"NUL", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, nullptr);

    STARTUPINFOW si{sizeof si};
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = nul;
    si.hStdOutput = si.hStdError = wr;
    PROCESS_INFORMATION pi{};
    wstring cmd = command;
    BOOL ok = CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, TRUE, CREATE_NO_WINDOW | CREATE_SUSPENDED,
                             nullptr, cwd.c_str(), &si, &pi);
    DWORD err = GetLastError();
    CloseHandle(wr);
    CloseHandle(nul);
    if (!ok) {
        CloseHandle(rd);
        throw Error("could not start " + narrow(command) + " (error " + std::to_string(err) + ")");
    }
    AssignProcessToJobObject(g_job, pi.hProcess);
    ResumeThread(pi.hThread);

    std::string line;
    char buf[4096];
    DWORD got;
    auto flush = [&] {
        while (!line.empty() && line.back() == '\r') line.pop_back();
        if (!quiet && !line.empty()) log(line);
        line.clear();
    };
    while (ReadFile(rd, buf, sizeof buf, &got, nullptr) && got)
        for (DWORD i = 0; i < got; i++) {
            if (buf[i] == '\n') flush();
            else line += buf[i];
        }
    flush();
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 1;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(rd);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return code;
}

static wstring tar() { return quote(env(L"SystemRoot") + L"\\System32\\tar.exe"); }

static std::string sha256(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    std::string data((std::istreambuf_iterator<char>(in)), {});
    unsigned char hash[32];
    if (BCryptHash(BCRYPT_SHA256_ALG_HANDLE, nullptr, 0, (PUCHAR)data.data(), (ULONG)data.size(), hash, 32) != 0)
        throw Error("could not compute a checksum");
    std::string hex;
    for (unsigned char b : hash) {
        hex += "0123456789abcdef"[b >> 4];
        hex += "0123456789abcdef"[b & 15];
    }
    return hex;
}

// ── Install steps ───────────────────────────────────────────────────────────

static fs::path venv_python(const fs::path& dir) { return dir / L".venv" / L"Scripts" / L"python.exe"; }

static bool python_works(const fs::path& dir) {
    fs::path py = venv_python(dir);
    return fs::exists(py) &&
           run(quote(py) + L" -c \"import sys; sys.exit(sys.version_info < (3, 10))\"", dir, true) == 0;
}

static void unpack(const fs::path& dir) {
    if (fs::exists(dir / L".git")) {
        log("This folder is a git checkout, so its source is left as it is.");
        if (!fs::exists(dir / L"core" / L"manage.py"))
            throw Error("this checkout is too old for the installer; run 'git pull' in it first");
        return;
    }
    bool ours = fs::exists(dir / MARKER) || (fs::exists(dir / L"main.py") && fs::exists(dir / L"core"));
    if (fs::exists(dir) && !fs::is_empty(dir) && !ours)
        throw Error("that folder already contains other files; choose an empty or new one");

    log("Unpacking NexusRE-MCP...");
    bool fresh = !fs::exists(dir) || fs::is_empty(dir);
    fs::create_directories(dir);
    if (fresh) std::ofstream(dir / MARKER) << "Created by NexusRE-Setup. Uninstall deletes this folder.\n";

    HRSRC res = FindResourceW(nullptr, MAKEINTRESOURCEW(101), (LPCWSTR)RT_RCDATA);
    HGLOBAL mem = res ? LoadResource(nullptr, res) : nullptr;
    if (!mem) throw Error("the embedded files are missing; download the installer again");
    fs::path zip = dir / L"payload.tmp.zip";
    {
        std::ofstream out(zip, std::ios::binary);
        out.write((const char*)LockResource(mem), SizeofResource(nullptr, res));
        if (!out) throw Error("could not write to the install folder");
    }
    // Relative name + working directory avoids tar's trouble with non-ASCII paths.
    DWORD code = run(tar() + L" -xf payload.tmp.zip", dir);
    std::error_code ignored;
    fs::remove(zip, ignored);
    if (code != 0) throw Error("could not unpack the files (is the server running from this folder?)");
}

static fs::path get_uv(const fs::path& dir) {
    wchar_t found[32768];
    if (SearchPathW(nullptr, L"uv.exe", nullptr, 32768, found, nullptr)) return found;
    for (fs::path p : {fs::path(env(L"USERPROFILE")) / L".local" / L"bin" / L"uv.exe", dir / L".tools" / L"uv.exe"})
        if (fs::exists(p)) return p;

    log("Downloading uv (Python manager)...");
    fs::path tools = dir / L".tools";
    fs::create_directories(tools);
    fs::path zip = tools / L"uv.zip";
    HRESULT hr = URLDownloadToFileW(nullptr, UV_URL, zip.c_str(), 0, nullptr);
    if (FAILED(hr)) throw Error("could not download uv; check your internet connection");
    bool good = sha256(zip) == UV_SHA256;
    DWORD code = good ? run(tar() + L" -xf uv.zip", tools) : 1;
    std::error_code ignored;
    fs::remove(zip, ignored);
    if (!good) throw Error("the uv download failed its checksum, so it was discarded");
    if (code != 0 || !fs::exists(tools / L"uv.exe")) throw Error("could not unpack uv");
    return tools / L"uv.exe";
}

static void build_env(const fs::path& dir) {
    wstring uv = quote(get_uv(dir));
    if (!python_works(dir)) {
        log("Creating a private Python environment...");
        std::error_code ec;
        fs::remove_all(dir / L".venv", ec);
        if (run(uv + L" venv --python 3.12 .venv", dir) != 0) throw Error("could not create the Python environment");
    }
    log("Installing Python packages (the first time can take a few minutes)...");
    wstring pip = uv + L" pip install --python " + quote(venv_python(dir)) + L" -r pyproject.toml";
    if (run(pip + L" --extra all", dir) != 0) {
        log("[!] Some optional packages failed. Installing the required ones only...");
        if (run(pip, dir) != 0) throw Error("could not install the Python packages");
    }
}

static bool manage(const Options& o, const wstring& args) {
    return run(quote(venv_python(o.dir)) + L" -m core.manage " + args, o.dir) == 0;
}

static void do_install(const Options& o) {
    log("Install folder: " + narrow(o.dir));
    unpack(o.dir);
    build_env(o.dir);
    wstring args = L"install --clients " + o.clients;
    if (!o.plugins) args += L" --no-plugins";
    if (o.deep) args += L" --deep";
    if (!manage(o, args)) throw Error("finished, but with the problems listed above");
    log("\nDone. Restart your AI assistants and RE tools so they load NexusRE.");
}

static void do_check(const Options& o) {
    if (!fs::exists(o.dir / L"core" / L"manage.py")) throw Error("NexusRE-MCP is not installed in that folder");
    if (!python_works(o.dir)) throw Error("the Python environment is broken; click Install / Repair");
    if (!manage(o, L"check")) throw Error("problems found; click Install / Repair to fix them");
    log("\nEverything works.");
}

static void do_uninstall(const Options& o) {
    if (!fs::exists(o.dir / L"core" / L"manage.py")) throw Error("NexusRE-MCP is not installed in that folder");
    wstring args = o.plugins ? L"uninstall" : L"uninstall --no-plugins";
    bool clean = python_works(o.dir)
        ? manage(o, args)
        : run(quote(get_uv(o.dir)) + L" run --no-project --python 3.12 python -m core.manage " + args, o.dir) == 0;
    if (!clean) throw Error("some entries could not be removed, so the program folder was kept");

    if (!fs::exists(o.dir / MARKER) || fs::exists(o.dir / L".git")) {
        log("\nDisconnected everything. The folder was not created by this installer, so it was kept.");
        return;
    }
    fs::path db = o.dir / L"nexusre_brain.db";
    if (fs::exists(db)) {  // the user's saved knowledge and symbol history
        fs::path keep = fs::path(env(L"USERPROFILE")) / L".nexusre" / L"nexusre_brain.backup.db";
        fs::create_directories(keep.parent_path());
        fs::copy_file(db, keep, fs::copy_options::overwrite_existing);
        log("Saved your knowledge base to " + narrow(keep));
    }
    std::error_code ec;
    fs::remove_all(o.dir, ec);
    if (ec) throw Error("disconnected everything, but some files are in use. Close your AI assistants and delete " +
                        narrow(o.dir));
    log("\nNexusRE-MCP was removed.");
}

static bool perform(const Options& o) {
    try {
        if (o.dir.empty() || !o.dir.is_absolute()) throw Error("choose a full folder path, such as C:\\Tools\\NexusRE-MCP");
        if (o.action == L"install") do_install(o);
        else if (o.action == L"check") do_check(o);
        else if (o.action == L"uninstall") do_uninstall(o);
        else throw Error("unknown action: " + narrow(o.action));
        return true;
    } catch (const fs::filesystem_error& e) {
        log("\n[ERROR] " + narrow(e.path1()) + ": Windows error " + std::to_string(e.code().value()));
    } catch (const std::exception& e) {
        log(std::string("\n[ERROR] ") + e.what());
    }
    return false;
}

static fs::path default_dir() {
    fs::path docs = fs::path(env(L"USERPROFILE")) / L"Documents" / L"NexusRE-MCP";
    if (fs::exists(docs / L"main.py")) return docs;  // where earlier versions were set up
    return fs::path(env(L"LOCALAPPDATA")) / L"Programs" / L"NexusRE-MCP";
}

// ── Window ──────────────────────────────────────────────────────────────────

enum { ID_DIR = 10, ID_BROWSE, ID_CLIENTS, ID_PLUGINS, ID_DEEP, ID_INSTALL, ID_CHECK, ID_UNINSTALL, ID_ADMIN, ID_BAR, ID_LOG };
enum { WM_LOG = WM_APP + 1, WM_DONE };

static HWND g_wnd;
static std::atomic<bool> g_busy;
static Options g_options;
static int g_dpi = 96;
static HFONT g_font, g_title, g_mono;

static int px(int v) { return MulDiv(v, g_dpi, 96); }
static HWND item(int id) { return GetDlgItem(g_wnd, id); }

static HWND add(const wchar_t* cls, const wchar_t* text, DWORD style, int id, int x, int y, int w, int h,
                HFONT font = nullptr, DWORD ex = 0) {
    HWND c = CreateWindowExW(ex, cls, text, WS_CHILD | WS_VISIBLE | style, px(x), px(y), px(w), px(h), g_wnd,
                             (HMENU)(INT_PTR)id, GetModuleHandleW(nullptr), nullptr);
    SendMessageW(c, WM_SETFONT, (WPARAM)(font ? font : g_font), TRUE);
    return c;
}

static void append(const wstring& text) {
    HWND e = item(ID_LOG);
    int n = GetWindowTextLengthW(e);
    SendMessageW(e, EM_SETSEL, n, n);
    SendMessageW(e, EM_REPLACESEL, FALSE, (LPARAM)text.c_str());
}

static void build_window() {
    add(L"STATIC", L"NexusRE-MCP", 0, 0, 20, 14, 400, 32, g_title);
    add(L"STATIC", L"Connects your AI assistants to IDA, Ghidra, x64dbg, Cheat Engine and more.", 0, 0, 20, 48, 600, 20);

    add(L"STATIC", L"Install folder:", 0, 0, 20, 85, 110, 20);
    add(L"EDIT", g_options.dir.c_str(), WS_TABSTOP | ES_AUTOHSCROLL, ID_DIR, 135, 82, 400, 24, nullptr, WS_EX_CLIENTEDGE);
    add(L"BUTTON", L"Browse...", WS_TABSTOP, ID_BROWSE, 545, 81, 95, 26);

    add(L"STATIC", L"AI assistants:", 0, 0, 20, 119, 110, 20);
    HWND combo = add(L"COMBOBOX", L"", WS_TABSTOP | CBS_DROPDOWNLIST, ID_CLIENTS, 135, 116, 400, 120);
    for (const wchar_t* s : {L"Connect the ones installed on this PC", L"Connect every supported assistant", L"Don't connect any"})
        SendMessageW(combo, CB_ADDSTRING, 0, (LPARAM)s);
    SendMessageW(combo, CB_SETCURSEL, g_options.clients == L"all" ? 1 : g_options.clients == L"none" ? 2 : 0, 0);

    add(L"BUTTON", L"Install plugins into my reverse-engineering tools", WS_TABSTOP | BS_AUTOCHECKBOX, ID_PLUGINS, 135, 148, 480, 22);
    add(L"BUTTON", L"Search every drive for tools (slow)", WS_TABSTOP | BS_AUTOCHECKBOX, ID_DEEP, 135, 172, 480, 22);
    CheckDlgButton(g_wnd, ID_PLUGINS, g_options.plugins ? BST_CHECKED : BST_UNCHECKED);
    CheckDlgButton(g_wnd, ID_DEEP, g_options.deep ? BST_CHECKED : BST_UNCHECKED);

    add(L"BUTTON", L"Install / Repair", WS_TABSTOP | BS_DEFPUSHBUTTON, ID_INSTALL, 20, 208, 150, 32);
    add(L"BUTTON", L"Check", WS_TABSTOP, ID_CHECK, 180, 208, 100, 32);
    add(L"BUTTON", L"Uninstall", WS_TABSTOP, ID_UNINSTALL, 290, 208, 100, 32);
    HWND admin = add(L"BUTTON", L"Run as administrator", WS_TABSTOP, ID_ADMIN, 470, 208, 170, 32);
    SendMessageW(admin, BCM_SETSHIELD, 0, TRUE);
    if (IsUserAnAdmin()) ShowWindow(admin, SW_HIDE);

    add(PROGRESS_CLASSW, L"", PBS_MARQUEE, ID_BAR, 20, 252, 620, 8);
    add(L"EDIT", L"", WS_TABSTOP | WS_VSCROLL | ES_MULTILINE | ES_READONLY, ID_LOG, 20, 270, 620, 270, g_mono, WS_EX_CLIENTEDGE);
    SendMessageW(item(ID_LOG), EM_SETLIMITTEXT, 0, 0);
    append(L"Ready. Choose your options and click Install / Repair.\r\n");
}

static void read_options() {
    wchar_t dir[32768];
    GetWindowTextW(item(ID_DIR), dir, 32768);
    static const wchar_t* modes[] = {L"detected", L"all", L"none"};
    g_options.dir = fs::path(dir).lexically_normal();
    g_options.clients = modes[SendMessageW(item(ID_CLIENTS), CB_GETCURSEL, 0, 0)];
    g_options.plugins = IsDlgButtonChecked(g_wnd, ID_PLUGINS) == BST_CHECKED;
    g_options.deep = IsDlgButtonChecked(g_wnd, ID_DEEP) == BST_CHECKED;
}

static void set_busy(bool busy) {
    g_busy = busy;
    for (int id : {ID_DIR, ID_BROWSE, ID_CLIENTS, ID_PLUGINS, ID_DEEP, ID_INSTALL, ID_CHECK, ID_UNINSTALL, ID_ADMIN})
        EnableWindow(item(id), !busy);
    SendMessageW(item(ID_BAR), PBM_SETMARQUEE, busy, 30);
    if (!busy) InvalidateRect(item(ID_BAR), nullptr, TRUE);
}

static void start(const wchar_t* action) {
    read_options();
    g_options.action = action;
    g_options.plugins = g_options.plugins || g_options.action == L"uninstall";
    SetWindowTextW(item(ID_LOG), L"");
    set_busy(true);
    std::thread([o = g_options] { PostMessageW(g_wnd, WM_DONE, perform(o), 0); }).detach();
}

static void browse() {
    IFileOpenDialog* dlg = nullptr;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_ALL, IID_PPV_ARGS(&dlg)))) return;
    dlg->SetOptions(FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
    IShellItem* picked = nullptr;
    if (SUCCEEDED(dlg->Show(g_wnd)) && SUCCEEDED(dlg->GetResult(&picked))) {
        PWSTR path = nullptr;
        if (SUCCEEDED(picked->GetDisplayName(SIGDN_FILESYSPATH, &path))) {
            fs::path p = path;
            CoTaskMemFree(path);
            std::error_code ec;
            // Picking "Documents" should not fill Documents itself.
            if (!fs::exists(p / L"main.py", ec) && !fs::is_empty(p, ec)) p /= L"NexusRE-MCP";
            SetWindowTextW(item(ID_DIR), p.c_str());
        }
        picked->Release();
    }
    dlg->Release();
}

static void elevate() {
    read_options();
    wchar_t self[32768];
    GetModuleFileNameW(nullptr, self, 32768);
    wstring args = L"--dir \"" + g_options.dir.wstring() + L"\" --clients " + g_options.clients;
    if (!g_options.plugins) args += L" --no-plugins";
    if (g_options.deep) args += L" --deep";
    if ((INT_PTR)ShellExecuteW(g_wnd, L"runas", self, args.c_str(), nullptr, SW_SHOWNORMAL) > 32) DestroyWindow(g_wnd);
}

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) {
    switch (m) {
    case WM_COMMAND:
        if (HIWORD(w) != BN_CLICKED || g_busy) break;
        switch (LOWORD(w)) {
        case ID_BROWSE: browse(); break;
        case ID_INSTALL: start(L"install"); break;
        case ID_CHECK: start(L"check"); break;
        case ID_ADMIN: elevate(); break;
        case ID_UNINSTALL:
            if (MessageBoxW(h, L"Disconnect NexusRE-MCP from every AI assistant and RE tool?\n\n"
                               L"If this installer created the install folder, the folder is deleted too. "
                               L"Your knowledge base is saved first.",
                            L"Uninstall NexusRE-MCP", MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) == IDYES)
                start(L"uninstall");
            break;
        }
        return 0;
    case WM_CTLCOLORSTATIC:
        SetBkMode((HDC)w, TRANSPARENT);
        return (LRESULT)GetSysColorBrush(COLOR_WINDOW);
    case WM_LOG: {
        wstring* s = (wstring*)l;
        append(*s);
        delete s;
        return 0;
    }
    case WM_DONE:
        set_busy(false);
        if (!w) MessageBeep(MB_ICONWARNING);
        return 0;
    case WM_CLOSE:
        if (g_busy && MessageBoxW(h, L"Setup is still running. Stop it and close?", L"NexusRE-MCP Setup",
                                  MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2) != IDYES)
            return 0;
        if (g_busy) ExitProcess(2);  // the job object ends any child process
        DestroyWindow(h);
        return 0;
    case WM_DESTROY:
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static int run_window(HINSTANCE inst, int show) {
    (void)CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    INITCOMMONCONTROLSEX icc{sizeof icc, ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES};
    InitCommonControlsEx(&icc);
    HDC dc = GetDC(nullptr);
    g_dpi = GetDeviceCaps(dc, LOGPIXELSX);
    ReleaseDC(nullptr, dc);
    auto font = [](int size, int weight, const wchar_t* face) {
        return CreateFontW(-px(size), 0, 0, 0, weight, 0, 0, 0, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, face);
    };
    g_font = font(14, FW_NORMAL, L"Segoe UI");
    g_title = font(24, FW_SEMIBOLD, L"Segoe UI");
    g_mono = font(13, FW_NORMAL, L"Consolas");

    WNDCLASSW wc{};
    wc.lpfnWndProc = proc;
    wc.hInstance = inst;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);
    wc.hIcon = LoadIcon(nullptr, IDI_APPLICATION);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = L"NexusRESetup";
    RegisterClassW(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT r{0, 0, px(660), px(560)};
    AdjustWindowRect(&r, style, FALSE);
    g_wnd = CreateWindowW(wc.lpszClassName, L"NexusRE-MCP Setup " NEXUSRE_VERSION, style, CW_USEDEFAULT, CW_USEDEFAULT,
                          r.right - r.left, r.bottom - r.top, nullptr, nullptr, inst, nullptr);
    build_window();
    g_log = [](const std::string& s) {
        wstring text;
        for (wchar_t c : widen(s) + L"\n") {
            if (c == L'\n') text += L'\r';
            text += c;
        }
        PostMessageW(g_wnd, WM_LOG, 0, (LPARAM) new wstring(text));
    };
    ShowWindow(g_wnd, show);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0) > 0)
        if (!IsDialogMessageW(g_wnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    return 0;
}

static int run_silent() {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!out && AttachConsole(ATTACH_PARENT_PROCESS))
        out = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_WRITE, nullptr, OPEN_EXISTING, 0, nullptr);
    g_log = [out](const std::string& s) {
        std::string text = s + "\r\n";
        DWORD n;
        if (out) WriteFile(out, text.data(), (DWORD)text.size(), &n, nullptr);
    };
    return perform(g_options) ? 0 : 1;
}

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE, PWSTR, int show) {
    g_job = CreateJobObjectW(nullptr, nullptr);
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limit{};
    limit.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &limit, sizeof limit);

    SetEnvironmentVariableW(L"PYTHONUTF8", L"1");
    SetEnvironmentVariableW(L"PYTHONUNBUFFERED", L"1");
    SetEnvironmentVariableW(L"NO_COLOR", L"1");
    for (const wchar_t* v : {L"PYTHONHOME", L"PYTHONPATH", L"VIRTUAL_ENV"}) SetEnvironmentVariableW(v, nullptr);

    g_options.dir = default_dir();
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    bool bad = false;
    for (int i = 1; i < argc; i++) {
        wstring a = argv[i];
        bool more = i + 1 < argc;
        if (a == L"--silent" && more) { g_options.silent = true; g_options.action = argv[++i]; }
        else if (a == L"--dir" && more) g_options.dir = fs::path(argv[++i]).lexically_normal();
        else if (a == L"--clients" && more) g_options.clients = argv[++i];
        else if (a == L"--no-plugins") g_options.plugins = false;
        else if (a == L"--deep") g_options.deep = true;
        else bad = true;
    }
    LocalFree(argv);
    if (g_options.clients != L"detected" && g_options.clients != L"all" && g_options.clients != L"none") bad = true;
    if (bad) {
        if (!g_options.silent)
            MessageBoxW(nullptr, L"Usage: NexusRE-Setup.exe --silent install|check|uninstall [--dir PATH]\n"
                                 L"  [--clients detected|all|none] [--no-plugins] [--deep]",
                        L"NexusRE-MCP Setup", MB_ICONINFORMATION);
        return 2;
    }
    return g_options.silent ? run_silent() : run_window(inst, show);
}
