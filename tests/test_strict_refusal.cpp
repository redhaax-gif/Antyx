#include <cerrno>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#else
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

constexpr int kExpectedExitOk = 0;
constexpr int kExpectedExitUsage = 64;
constexpr int kExpectedExitRefusal = 69;

struct ProcessResult {
    bool launched = false;
    int exit_code = -1;
    std::string combined_output;
};

#if defined(_WIN32)

std::string QuoteWindowsArg(const std::string& arg) {
    if (!arg.empty() && arg.find_first_of(" \t\n\v\"") == std::string::npos) {
        return arg;
    }
    std::string quoted = "\"";
    std::size_t backslashes = 0;
    for (char c : arg) {
        if (c == '\\') {
            ++backslashes;
        } else if (c == '"') {
            quoted.append(backslashes * 2 + 1, '\\');
            quoted.push_back('"');
            backslashes = 0;
        } else {
            quoted.append(backslashes, '\\');
            quoted.push_back(c);
            backslashes = 0;
        }
    }
    quoted.append(backslashes * 2, '\\');
    quoted.push_back('"');
    return quoted;
}

ProcessResult RunProcess(const std::string& exe_path, const std::vector<std::string>& args) {
    ProcessResult result;

    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    sa.lpSecurityDescriptor = nullptr;

    HANDLE read_pipe = nullptr;
    HANDLE write_pipe = nullptr;
    if (!CreatePipe(&read_pipe, &write_pipe, &sa, 0)) {
        return result;
    }
    SetHandleInformation(read_pipe, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = write_pipe;
    si.hStdError = write_pipe;
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);

    PROCESS_INFORMATION pi{};

    std::string cmd_line = QuoteWindowsArg(exe_path);
    for (const auto& a : args) {
        cmd_line.push_back(' ');
        cmd_line += QuoteWindowsArg(a);
    }

    std::vector<char> mutable_cmd(cmd_line.begin(), cmd_line.end());
    mutable_cmd.push_back('\0');

    BOOL ok = CreateProcessA(
        exe_path.c_str(),
        mutable_cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        0,
        nullptr,
        nullptr,
        &si,
        &pi);

    CloseHandle(write_pipe);

    if (!ok) {
        CloseHandle(read_pipe);
        return result;
    }

    result.launched = true;
    char buffer[512];
    DWORD bytes_read = 0;
    while (ReadFile(read_pipe, buffer, sizeof(buffer), &bytes_read, nullptr) && bytes_read > 0) {
        result.combined_output.append(buffer, static_cast<std::size_t>(bytes_read));
    }

    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD code = 0;
    if (GetExitCodeProcess(pi.hProcess, &code)) {
        result.exit_code = static_cast<int>(code);
    }

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(read_pipe);
    return result;
}

#else

ProcessResult RunProcess(const std::string& exe_path, const std::vector<std::string>& args) {
    ProcessResult result;
    int pipefd[2] = {-1, -1};
    if (pipe(pipefd) != 0) {
        return result;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return result;
    }

    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        dup2(pipefd[1], STDERR_FILENO);
        close(pipefd[1]);

        std::vector<std::string> storage;
        storage.reserve(args.size() + 1);
        storage.push_back(exe_path);
        for (const auto& a : args) {
            storage.push_back(a);
        }

        std::vector<char*> argv_exec;
        argv_exec.reserve(storage.size() + 1);
        for (auto& s : storage) {
            argv_exec.push_back(s.data());
        }
        argv_exec.push_back(nullptr);

        execv(exe_path.c_str(), argv_exec.data());
        _exit(127);
    }

    close(pipefd[1]);
    result.launched = true;

    char buffer[512];
    ssize_t n = 0;
    while ((n = read(pipefd[0], buffer, sizeof(buffer))) > 0) {
        result.combined_output.append(buffer, static_cast<std::size_t>(n));
    }
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            return result;
        }
    }
    if (WIFEXITED(status)) {
        result.exit_code = WEXITSTATUS(status);
    }
    return result;
}

#endif

bool Contains(const std::string& haystack, const std::string& needle) {
    return haystack.find(needle) != std::string::npos;
}

bool Fail(const std::string& test_name, const std::string& reason, const ProcessResult& res) {
    std::cerr << "[ECHEC] " << test_name << ": " << reason << "\n"
              << "  code=" << res.exit_code << "\n"
              << "  sortie:\n" << res.combined_output << "\n";
    return false;
}

}  // namespace

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: test_strict_refusal <chemin_vers_antyx_diag>\n";
        return 2;
    }

    const std::string diag_bin = argv[1];
    bool all_ok = true;

    // 1. Aide (--help) -> code 0
    {
        const auto res = RunProcess(diag_bin, {"--help"});
        if (!res.launched || res.exit_code != kExpectedExitOk || !Contains(res.combined_output, "69")) {
            all_ok = Fail("help", "attendu code 0 et mention du code 69", res) && all_ok;
        } else {
            std::cout << "[OK] --help -> code 0\n";
        }
    }

    // 2. Diagnostic par defaut -> code 69, plateforme et protections indisponibles
    {
        const auto res = RunProcess(diag_bin, {});
#if defined(_WIN32)
        const std::string expected_platform = "Plateforme          : Windows";
#elif defined(__linux__)
        const std::string expected_platform = "Plateforme          : Linux";
#else
        const std::string expected_platform = "Plateforme          :";
#endif
        if (!res.launched || res.exit_code != kExpectedExitRefusal ||
            !Contains(res.combined_output, expected_platform) ||
            !Contains(res.combined_output, "PROTECTIONS INDISPONIBLES") ||
            !Contains(res.combined_output, "REFUS STRICT")) {
            all_ok = Fail("diagnostic_defaut", "attendu code 69, plateforme, protections indisponibles et REFUS STRICT", res) && all_ok;
        } else {
            std::cout << "[OK] diagnostic par defaut -> code 69 + plateforme + protections indisponibles\n";
        }
    }

    // 3. Refus strict sur --run : code 69, message explicite et AUCUN lancement (fichier temoin non cree)
    {
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        const std::filesystem::path sentinel =
            std::filesystem::temp_directory_path() / ("antyx_sentinel_" + std::to_string(stamp) + ".tmp");
        std::error_code ec;
        std::filesystem::remove(sentinel, ec);

#if defined(_WIN32)
        const std::vector<std::string> run_args = {
            "--run", "cmd.exe", "/C", "echo launched > \"" + sentinel.string() + "\""
        };
#else
        const std::vector<std::string> run_args = {
            "--run", "/bin/sh", "-c", "touch '" + sentinel.string() + "'"
        };
#endif
        const auto res = RunProcess(diag_bin, run_args);
        const bool sentinel_created = std::filesystem::exists(sentinel, ec);
        if (sentinel_created) {
            std::filesystem::remove(sentinel, ec);
        }

        if (!res.launched || res.exit_code != kExpectedExitRefusal || sentinel_created ||
            !Contains(res.combined_output, "REFUS STRICT") ||
            !Contains(res.combined_output, "aucun lancement effectue")) {
            all_ok = Fail("refus_strict_run",
                          sentinel_created ? "le fichier temoin a ete cree (lancement interdit!)"
                                           : "attendu code 69 et message de refus strict",
                          res) && all_ok;
        } else {
            std::cout << "[OK] --run -> code 69, refus strict confirme, aucun lancement effectue\n";
        }
    }

    // 4. --run sans cible -> code 64 (usage)
    {
        const auto res = RunProcess(diag_bin, {"--run"});
        if (!res.launched || res.exit_code != kExpectedExitUsage) {
            all_ok = Fail("run_sans_cible", "attendu code 64", res) && all_ok;
        } else {
            std::cout << "[OK] --run sans cible -> code 64\n";
        }
    }

    return all_ok ? 0 : 1;
}
