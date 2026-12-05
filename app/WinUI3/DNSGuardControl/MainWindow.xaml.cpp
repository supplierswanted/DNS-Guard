#include "pch.h"
#include "MainWindow.xaml.h"
#if __has_include("MainWindow.g.cpp")
#include "MainWindow.g.cpp"
#endif

#include <winrt/Microsoft.UI.Windowing.h>
#include "dnsguard/DNSProbe.hpp"
#include "dnsguard/PolicyListManager.hpp"
#include <algorithm>
#include <chrono>
#include <cctype>
#include <ctime>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <stdexcept>

using namespace winrt;
using namespace Microsoft::UI::Xaml;

namespace winrt::DNSGuardControl::implementation
{
    namespace
    {
        std::string serviceStateName(dnsguard::WindowsServiceState state)
        {
            switch (state)
            {
            case dnsguard::WindowsServiceState::stopped: return "Stopped";
            case dnsguard::WindowsServiceState::start_pending: return "Starting";
            case dnsguard::WindowsServiceState::stop_pending: return "Stopping";
            case dnsguard::WindowsServiceState::running: return "Running";
            case dnsguard::WindowsServiceState::continue_pending: return "Resuming";
            case dnsguard::WindowsServiceState::pause_pending: return "Pausing";
            case dnsguard::WindowsServiceState::paused: return "Paused";
            default: return "Unknown";
            }
        }

        std::wstring formatFeedWriteTime(const std::filesystem::path& path)
        {
            const auto fileTime = std::filesystem::last_write_time(path);
            const auto systemTime = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
                fileTime - std::filesystem::file_time_type::clock::now() +
                std::chrono::system_clock::now());
            const auto time = std::chrono::system_clock::to_time_t(systemTime);
            std::tm local{};
            if (localtime_s(&local, &time) != 0)
                throw std::runtime_error("could not format feed file time");
            std::wostringstream output;
            output << std::put_time(&local, L"%Y-%m-%d %H:%M:%S");
            return output.str();
        }
    }

    void MainWindow::OnLoaded(IInspectable const&, RoutedEventArgs const&)
    {
        RefreshServiceAsync();
    }

    void MainWindow::OnRefreshClick(IInspectable const&, RoutedEventArgs const&)
    {
        RefreshServiceAsync();
    }

    void MainWindow::OnStartClick(IInspectable const&, RoutedEventArgs const&)
    {
        StartServiceAsync();
    }

    void MainWindow::OnStopClick(IInspectable const&, RoutedEventArgs const&)
    {
        StopServiceAsync();
    }

    void MainWindow::OnLoadConfigClick(IInspectable const&, RoutedEventArgs const&)
    {
        try
        {
            const auto path = std::filesystem::path(
                std::wstring(ConfigPathBox().Text().c_str()));
            if (path.empty())
                throw std::invalid_argument("select a DNS Guard configuration file first");
            config_ = dnsguard::loadProxyConfig(path);
            renderConfig(*config_);
            StatusText().Text(L"Configuration loaded. The running service is not reconfigured by this action.");
        }
        catch (const std::exception& error)
        {
            showError("Configuration load failed", error);
        }
    }

    void MainWindow::OnBlockClick(IInspectable const&, RoutedEventArgs const&)
    {
        applyDomain(dnsguard::DomainRuleChange::block);
    }

    void MainWindow::OnUnblockClick(IInspectable const&, RoutedEventArgs const&)
    {
        applyDomain(dnsguard::DomainRuleChange::allow);
    }

    void MainWindow::OnVerifyDnsClick(IInspectable const&, RoutedEventArgs const&)
    {
        VerifyDnsAsync();
    }

    void MainWindow::OnOverviewClick(IInspectable const&, RoutedEventArgs const&)
    {
        showPage(0, L"Overview");
    }

    void MainWindow::OnActivityClick(IInspectable const&, RoutedEventArgs const&)
    {
        showPage(1, L"Activity");
    }

    void MainWindow::OnBlocklistClick(IInspectable const&, RoutedEventArgs const&)
    {
        showPage(2, L"Blocklist");
    }

    void MainWindow::OnSettingsClick(IInspectable const&, RoutedEventArgs const&)
    {
        showPage(3, L"Settings");
    }

    void MainWindow::OnThemeChanged(IInspectable const&, Controls::SelectionChangedEventArgs const&)
    {
        const auto selected = ThemeSelector().SelectedItem().try_as<Controls::ComboBoxItem>();
        if (!selected)
            return;
        const auto theme = to_string(selected.Content().as<hstring>());
        if (theme == "Light")
        {
            RootGrid().RequestedTheme(ElementTheme::Light);
            AppWindow().TitleBar().PreferredTheme(
                Microsoft::UI::Windowing::TitleBarTheme::Light);
        }
        else if (theme == "Dark")
        {
            RootGrid().RequestedTheme(ElementTheme::Dark);
            AppWindow().TitleBar().PreferredTheme(
                Microsoft::UI::Windowing::TitleBarTheme::Dark);
        }
        else
        {
            RootGrid().RequestedTheme(ElementTheme::Default);
            AppWindow().TitleBar().PreferredTheme(
                Microsoft::UI::Windowing::TitleBarTheme::UseDefaultAppMode);
        }
    }

    winrt::fire_and_forget MainWindow::RefreshServiceAsync()
    {
        auto lifetime = get_strong();
        const auto queue = DispatcherQueue();
        std::optional<dnsguard::WindowsServiceSnapshot> snapshot;
        std::string errorMessage;
        co_await winrt::resume_background();
        try
        {
            snapshot = dnsguard::WindowsServiceControl().query();
        }
        catch (const std::exception& error)
        {
            errorMessage = error.what();
        }
        co_await wil::resume_foreground(queue);
        if (snapshot)
        {
            lifetime->renderService(*snapshot);
        }
        else
        {
            lifetime->ServiceStateText().Text(L"Service status unavailable");
            lifetime->StartButton().IsEnabled(false);
            lifetime->StopButton().IsEnabled(false);
            lifetime->StatusText().Text(winrt::to_hstring(
                std::string("Status query failed: ") + errorMessage));
        }
    }

    winrt::fire_and_forget MainWindow::StartServiceAsync()
    {
        auto lifetime = get_strong();
        const auto queue = DispatcherQueue();
        std::optional<dnsguard::WindowsServiceSnapshot> snapshot;
        std::string errorMessage;
        co_await winrt::resume_background();
        try
        {
            snapshot = dnsguard::WindowsServiceControl().start();
        }
        catch (const std::exception& error)
        {
            errorMessage = error.what();
        }
        co_await wil::resume_foreground(queue);
        if (snapshot)
        {
            lifetime->renderService(*snapshot);
            lifetime->StatusText().Text(L"DNS Guard service started.");
        }
        else
        {
            lifetime->StatusText().Text(winrt::to_hstring(
                std::string("Start failed: ") + errorMessage));
            lifetime->RefreshServiceAsync();
        }
    }

    winrt::fire_and_forget MainWindow::StopServiceAsync()
    {
        auto lifetime = get_strong();
        const auto queue = DispatcherQueue();
        std::optional<dnsguard::WindowsServiceSnapshot> snapshot;
        std::string errorMessage;
        co_await winrt::resume_background();
        try
        {
            snapshot = dnsguard::WindowsServiceControl().stop();
        }
        catch (const std::exception& error)
        {
            errorMessage = error.what();
        }
        co_await wil::resume_foreground(queue);
        if (snapshot)
        {
            lifetime->renderService(*snapshot);
            lifetime->StatusText().Text(L"DNS Guard service stopped.");
        }
        else
        {
            lifetime->StatusText().Text(winrt::to_hstring(
                std::string("Stop failed: ") + errorMessage));
            lifetime->RefreshServiceAsync();
        }
    }

    winrt::fire_and_forget MainWindow::VerifyDnsAsync()
    {
        auto lifetime = get_strong();
        const auto queue = DispatcherQueue();
        if (!config_)
        {
            StatusText().Text(L"Load the service configuration before verifying DNS.");
            co_return;
        }

        const auto configPath = config_->config_path;
        auto domain = to_string(DomainBox().Text());
        std::transform(domain.begin(), domain.end(), domain.begin(),
            [](unsigned char value) { return static_cast<char>(std::tolower(value)); });
        if (!domain.empty() && domain.back() == '.')
            domain.pop_back();
        if (domain.empty())
        {
            StatusText().Text(L"Enter a domain to query.");
            co_return;
        }
        const auto requestedRule = lastRuleDomain_ == domain ? lastRuleChange_ : std::nullopt;
        std::optional<dnsguard::BlockResponse> expectedBlockResponse;
        std::optional<dnsguard::DNSProbeResult> probe;
        std::string errorMessage;
        std::string blockResponseName;
        co_await winrt::resume_background();
        try
        {
            const auto config = dnsguard::loadProxyConfig(configPath);
            expectedBlockResponse = config.block_response;
            probe = dnsguard::queryConfiguredListener(config, domain);
            switch (*expectedBlockResponse)
            {
            case dnsguard::BlockResponse::refused:
                blockResponseName = "REFUSED (RCODE=5)";
                break;
            case dnsguard::BlockResponse::nxdomain:
                blockResponseName = "NXDOMAIN (RCODE=3)";
                break;
            case dnsguard::BlockResponse::null_ip:
                blockResponseName = "NULL-IP A answer (0.0.0.0)";
                break;
            }
        }
        catch (const std::exception& error)
        {
            errorMessage = error.what();
        }
        co_await wil::resume_foreground(queue);
        if (!probe || !expectedBlockResponse)
        {
            lifetime->StatusText().Text(winrt::to_hstring(
                std::string("DNS query failed: ") + errorMessage));
            co_return;
        }

        const bool matchesBlock = *expectedBlockResponse == dnsguard::BlockResponse::refused
            ? probe->response_code == 5
            : *expectedBlockResponse == dnsguard::BlockResponse::nxdomain
                ? probe->response_code == 3
                : probe->response_code == 0 && probe->has_null_ipv4_answer;
        std::ostringstream result;
        result << "UDP DNS response for " << domain << ": RCODE="
               << probe->response_code << ", answers=" << probe->answer_count << ". ";
        if (probe->truncated)
        {
            result << "The response is truncated, so policy behavior cannot be confirmed.";
        }
        else if (requestedRule == dnsguard::DomainRuleChange::block)
        {
            result << (matchesBlock ? "Observed the configured block response shape (" +
                blockResponseName + ")." :
                "The response did not match the configured block response (" +
                blockResponseName + ").");
        }
        else if (requestedRule == dnsguard::DomainRuleChange::allow)
        {
            result << (matchesBlock ?
                "The response still matches the configured block response; allow behavior is not confirmed." :
                "Observed a response outside the configured block response; this is consistent with allow behavior.");
        }
        result << " Response shape alone cannot prove policy origin; upstream answers can look the same.";
        lifetime->StatusText().Text(winrt::to_hstring(result.str()));
    }

    void MainWindow::renderService(dnsguard::WindowsServiceSnapshot const& snapshot)
    {
        ServiceStateText().Text(winrt::to_hstring(
            std::string("Service state: ") + serviceStateName(snapshot.state)));
        StartButton().IsEnabled(snapshot.state == dnsguard::WindowsServiceState::stopped);
        StopButton().IsEnabled(snapshot.state == dnsguard::WindowsServiceState::running);
    }

    void MainWindow::renderConfig(dnsguard::ProxyConfig const& config)
    {
        ListenText().Text(winrt::to_hstring(
            "Listen: " + config.listen_ipv4 + ":" + std::to_string(config.listen_port)));
        if (config.upstream_transport == dnsguard::DNSUpstreamTransport::doh)
        {
            UpstreamText().Text(winrt::to_hstring(
                "Upstream: DNS-over-HTTPS " + config.doh_url));
        }
        else
        {
            auto upstream = config.upstream_ipv4 + ":" + std::to_string(config.upstream_port);
            if (!config.secondary_upstream_ipv4.empty())
                upstream += " (secondary " + config.secondary_upstream_ipv4 + ":" +
                            std::to_string(config.secondary_upstream_port) + ")";
            UpstreamText().Text(winrt::to_hstring("Upstream: " + upstream));
        }

        try
        {
            const auto label = std::wstring(L"Feed file modified: ") +
                formatFeedWriteTime(config.feedlist_path) +
                L" (local time) - " + config.feedlist_path.wstring();
            FeedText().Text(winrt::hstring(label));
        }
        catch (const std::exception& error)
        {
            FeedText().Text(winrt::to_hstring(
                std::string("Feed file status unavailable: ") + error.what()));
        }
    }

    void MainWindow::applyDomain(dnsguard::DomainRuleChange change)
    {
        try
        {
            if (!config_)
                throw std::runtime_error("load the service configuration before changing policy");
            const auto domain = to_string(DomainBox().Text());
            if (domain.empty())
                throw std::invalid_argument("enter a domain first");
            dnsguard::applyDomainRule(config_->config_path, domain, change);
            lastRuleDomain_ = domain;
            std::transform(lastRuleDomain_.begin(), lastRuleDomain_.end(),
                lastRuleDomain_.begin(), [](unsigned char value) {
                    return static_cast<char>(std::tolower(value));
                });
            if (!lastRuleDomain_.empty() && lastRuleDomain_.back() == '.')
                lastRuleDomain_.pop_back();
            lastRuleChange_ = change;
            const auto action = change == dnsguard::DomainRuleChange::block
                ? "Block rule saved for " : "Allow rule saved for ";
            StatusText().Text(winrt::to_hstring(std::string(action) + domain +
                ". The service reloads validated list changes automatically. Verify the response using a DNS query."));
        }
        catch (const std::exception& error)
        {
            showError("Policy update failed", error);
        }
    }

    void MainWindow::showError(const char* operation, const std::exception& error)
    {
        StatusText().Text(winrt::to_hstring(std::string(operation) + ": " + error.what()));
    }

    void MainWindow::showPage(std::uint8_t page, std::wstring const& title)
    {
        OverviewPage().Visibility(page == 0 ? Visibility::Visible : Visibility::Collapsed);
        ActivityPage().Visibility(page == 1 ? Visibility::Visible : Visibility::Collapsed);
        BlocklistPage().Visibility(page == 2 ? Visibility::Visible : Visibility::Collapsed);
        SettingsPage().Visibility(page == 3 ? Visibility::Visible : Visibility::Collapsed);
        PageTitle().Text(winrt::hstring(title));
    }
}
