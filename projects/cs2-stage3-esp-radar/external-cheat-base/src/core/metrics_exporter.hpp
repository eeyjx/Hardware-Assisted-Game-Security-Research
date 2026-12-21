#pragma once

#include "performance_metrics.hpp"
#include "memory/memory.hpp"

#include <chrono>
#include <cstdint>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>

namespace metrics_exporter
{
    struct SessionMetadata
    {
        std::string buildLabel{"unlabelled"};
        std::string acquisitionBackend{"win32_rpm"};
        std::string startedUtc;
        std::string endedUtc;
        double durationSeconds{0.0};
        std::uint64_t targetPid{0};
    };

    inline std::string currentUtcIso8601()
    {
        const auto now = std::chrono::system_clock::now();
        const std::time_t tt = std::chrono::system_clock::to_time_t(now);
        std::tm utc{};
#ifdef _WIN32
        gmtime_s(&utc, &tt);
#else
        gmtime_r(&tt, &utc);
#endif
        std::ostringstream ss;
        ss << std::put_time(&utc, "%Y-%m-%dT%H:%M:%SZ");
        return ss.str();
    }

    namespace detail
    {
        inline std::string escapeJson(std::string_view input)
        {
            std::ostringstream out;
            for (unsigned char c : input) {
                switch (c) {
                case '"':  out << "\\\""; break;
                case '\\': out << "\\\\"; break;
                case '\b': out << "\\b";  break;
                case '\f': out << "\\f";  break;
                case '\n': out << "\\n";  break;
                case '\r': out << "\\r";  break;
                case '\t': out << "\\t";  break;
                default:
                    if (c < 0x20) {
                        out << "\\u" << std::hex << std::setw(4)
                            << std::setfill('0') << static_cast<int>(c)
                            << std::dec;
                    } else {
                        out << static_cast<char>(c);
                    }
                }
            }
            return out.str();
        }

        inline std::string escapeCsv(std::string_view input)
        {
            const bool needsQuotes =
                input.find_first_of(",\"\r\n") != std::string_view::npos;
            if (!needsQuotes) {
                return std::string(input);
            }
            std::string out;
            out.reserve(input.size() + 4);
            out.push_back('"');
            for (char c : input) {
                if (c == '"') {
                    out.push_back('"');
                }
                out.push_back(c);
            }
            out.push_back('"');
            return out;
        }

        inline double safeRatio(std::uint64_t num, std::uint64_t den) noexcept
        {
            return den == 0
                ? 0.0
                : static_cast<double>(num) / static_cast<double>(den);
        }

        inline double safeRate(double count, double seconds) noexcept
        {
            return seconds <= 0.0 ? 0.0 : count / seconds;
        }

        inline void ensureParentDir(const std::filesystem::path& path)
        {
            if (path.has_parent_path()) {
                std::error_code ec;
                std::filesystem::create_directories(path.parent_path(), ec);
            }
        }
    } // namespace detail

    inline bool writeSessionJson(
        const std::filesystem::path& path,
        const SessionMetadata& meta,
        const memory::ReadMetrics& readMetrics,
        const performance_metrics::DurationSnapshot& sampling,
        const performance_metrics::DurationSnapshot& render)
    {
        detail::ensureParentDir(path);
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) {
            return false;
        }

        const std::uint64_t missedSampling =
            performance_metrics::missedSamplingDeadlines.load(
                std::memory_order_relaxed);
        const std::uint64_t missedRender =
            performance_metrics::missedRenderDeadlines.load(
                std::memory_order_relaxed);
        const int samplingRateHz =
            performance_metrics::samplingRateHz.load(
                std::memory_order_relaxed);
        const int radarRateHz =
            performance_metrics::radarRateHz.load(
                std::memory_order_relaxed);

        const double readFailureRate =
            detail::safeRatio(readMetrics.failures, readMetrics.calls);
        const double readsPerSec =
            detail::safeRate(
                static_cast<double>(readMetrics.calls),
                meta.durationSeconds);
        const double bytesPerSec =
            detail::safeRate(
                static_cast<double>(readMetrics.bytesRequested),
                meta.durationSeconds);
        const double mbPerSec = bytesPerSec / (1024.0 * 1024.0);
        const double samplingMissRate =
            detail::safeRatio(missedSampling, sampling.samples);
        const double renderMissRate =
            detail::safeRatio(missedRender, render.samples);

        out << std::fixed << std::setprecision(6);
        out << "{\n";
        out << "  \"schema_version\": 1,\n";
        out << "  \"session\": {\n";
        out << "    \"build_label\": \"" << detail::escapeJson(meta.buildLabel) << "\",\n";
        out << "    \"acquisition_backend\": \"" << detail::escapeJson(meta.acquisitionBackend) << "\",\n";
        out << "    \"started_utc\": \"" << detail::escapeJson(meta.startedUtc) << "\",\n";
        out << "    \"ended_utc\": \"" << detail::escapeJson(meta.endedUtc) << "\",\n";
        out << "    \"duration_seconds\": " << meta.durationSeconds << ",\n";
        out << "    \"target_pid\": " << meta.targetPid << "\n";
        out << "  },\n";
        out << "  \"memory_reads\": {\n";
        out << "    \"calls\": " << readMetrics.calls << ",\n";
        out << "    \"failures\": " << readMetrics.failures << ",\n";
        out << "    \"failure_rate\": " << readFailureRate << ",\n";
        out << "    \"bytes_requested\": " << readMetrics.bytesRequested << ",\n";
        out << "    \"reads_per_second\": " << readsPerSec << ",\n";
        out << "    \"bytes_per_second\": " << bytesPerSec << ",\n";
        out << "    \"mib_per_second\": " << mbPerSec << "\n";
        out << "  },\n";
        out << "  \"sampling\": {\n";
        out << "    \"configured_rate_hz\": " << samplingRateHz << ",\n";
        out << "    \"radar_rate_hz\": " << radarRateHz << ",\n";
        out << "    \"samples\": " << sampling.samples << ",\n";
        out << "    \"avg_ms\": " << sampling.averageMilliseconds << ",\n";
        out << "    \"p50_ms\": " << sampling.p50Milliseconds << ",\n";
        out << "    \"p95_ms\": " << sampling.p95Milliseconds << ",\n";
        out << "    \"p99_ms\": " << sampling.p99Milliseconds << ",\n";
        out << "    \"max_ms\": " << sampling.maximumMilliseconds << ",\n";
        out << "    \"missed_deadlines\": " << missedSampling << ",\n";
        out << "    \"missed_deadline_rate\": " << samplingMissRate << "\n";
        out << "  },\n";
        out << "  \"render\": {\n";
        out << "    \"samples\": " << render.samples << ",\n";
        out << "    \"avg_ms\": " << render.averageMilliseconds << ",\n";
        out << "    \"p50_ms\": " << render.p50Milliseconds << ",\n";
        out << "    \"p95_ms\": " << render.p95Milliseconds << ",\n";
        out << "    \"p99_ms\": " << render.p99Milliseconds << ",\n";
        out << "    \"max_ms\": " << render.maximumMilliseconds << ",\n";
        out << "    \"missed_deadlines\": " << missedRender << ",\n";
        out << "    \"missed_deadline_rate\": " << renderMissRate << "\n";
        out << "  }\n";
        out << "}\n";

        return static_cast<bool>(out);
    }

    inline bool appendSessionCsv(
        const std::filesystem::path& path,
        const SessionMetadata& meta,
        const memory::ReadMetrics& readMetrics,
        const performance_metrics::DurationSnapshot& sampling,
        const performance_metrics::DurationSnapshot& render)
    {
        detail::ensureParentDir(path);
        std::error_code ec;
        const bool writeHeader =
            !std::filesystem::exists(path, ec) ||
            std::filesystem::file_size(path, ec) == 0;

        std::ofstream out(path, std::ios::binary | std::ios::app);
        if (!out) {
            return false;
        }

        const std::uint64_t missedSampling =
            performance_metrics::missedSamplingDeadlines.load(
                std::memory_order_relaxed);
        const std::uint64_t missedRender =
            performance_metrics::missedRenderDeadlines.load(
                std::memory_order_relaxed);
        const int samplingRateHz =
            performance_metrics::samplingRateHz.load(
                std::memory_order_relaxed);
        const int radarRateHz =
            performance_metrics::radarRateHz.load(
                std::memory_order_relaxed);

        const double readFailureRate =
            detail::safeRatio(readMetrics.failures, readMetrics.calls);
        const double readsPerSec =
            detail::safeRate(
                static_cast<double>(readMetrics.calls),
                meta.durationSeconds);
        const double mbPerSec =
            detail::safeRate(
                static_cast<double>(readMetrics.bytesRequested),
                meta.durationSeconds) / (1024.0 * 1024.0);

        if (writeHeader) {
            out << "started_utc,ended_utc,build_label,acquisition_backend,target_pid,"
                << "duration_s,read_calls,read_failures,read_failure_rate,"
                << "bytes_requested,reads_per_s,mib_per_s,"
                << "sampling_rate_hz,radar_rate_hz,sampling_samples,"
                << "sampling_avg_ms,sampling_p50_ms,sampling_p95_ms,sampling_p99_ms,sampling_max_ms,"
                << "sampling_missed_deadlines,"
                << "render_samples,render_avg_ms,render_p50_ms,render_p95_ms,render_p99_ms,render_max_ms,"
                << "render_missed_deadlines\n";
        }

        out << std::fixed << std::setprecision(6)
            << detail::escapeCsv(meta.startedUtc) << ','
            << detail::escapeCsv(meta.endedUtc) << ','
            << detail::escapeCsv(meta.buildLabel) << ','
            << detail::escapeCsv(meta.acquisitionBackend) << ','
            << meta.targetPid << ','
            << meta.durationSeconds << ','
            << readMetrics.calls << ','
            << readMetrics.failures << ','
            << readFailureRate << ','
            << readMetrics.bytesRequested << ','
            << readsPerSec << ','
            << mbPerSec << ','
            << samplingRateHz << ','
            << radarRateHz << ','
            << sampling.samples << ','
            << sampling.averageMilliseconds << ','
            << sampling.p50Milliseconds << ','
            << sampling.p95Milliseconds << ','
            << sampling.p99Milliseconds << ','
            << sampling.maximumMilliseconds << ','
            << missedSampling << ','
            << render.samples << ','
            << render.averageMilliseconds << ','
            << render.p50Milliseconds << ','
            << render.p95Milliseconds << ','
            << render.p99Milliseconds << ','
            << render.maximumMilliseconds << ','
            << missedRender << '\n';

        return static_cast<bool>(out);
    }
} // namespace metrics_exporter
