#pragma once

#include <QFile>
#include <QFileInfo>
#include <QString>

#if defined(Q_OS_LINUX)
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace antyx {
// Inspect and read the same descriptor. Reject replacements and incomplete reads.
inline bool readRegularLimited(const QString& path, qint64 maxBytes, QByteArray& out) {
    out.clear();
    if (path.isEmpty() || path.contains(QChar(0)) || maxBytes <= 0) return false;
    QFile file;
#if defined(Q_OS_LINUX)
    const auto name = QFile::encodeName(path);
    const int fd = ::open(name.constData(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)
            || !file.open(fd, QIODevice::ReadOnly, QFileDevice::AutoCloseHandle)) {
        ::close(fd);
        return false;
    }
    const qint64 size = st.st_size;
#else
    const QFileInfo info(path);
    if (!info.isFile() || info.isSymLink()) return false;
    file.setFileName(path);
    if (!file.open(QIODevice::ReadOnly)) return false;
    const auto size = file.size();
#endif
    if (size <= 0 || size > maxBytes) return false;
    const auto data = file.read(maxBytes + 1);
    if (file.error() != QFileDevice::NoError || data.size() != size) return false;
    out = data;
    return true;
}
}
