#pragma once

#include "MainWindow.g.h"
#include "dnsguard/DNSProxy.hpp"
#include "dnsguard/PolicyListManager.hpp"
#include "dnsguard/WindowsServiceControl.hpp"
#include <cstdint>
#include <exception>
#include <optional>
#include <string>

namespace winrt::DNSGuardControl::implementation
{
    struct MainWindow : MainWindowT<MainWindow>
    {
        MainWindow()
        {
        }

        void OnLoaded(winrt::Windows::Foundation::IInspectable const&,
                      Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnRefreshClick(winrt::Windows::Foundation::IInspectable const&,
                            Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnStartClick(winrt::Windows::Foundation::IInspectable const&,
                          Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnStopClick(winrt::Windows::Foundation::IInspectable const&,
                         Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnLoadConfigClick(winrt::Windows::Foundation::IInspectable const&,
                               Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnBlockClick(winrt::Windows::Foundation::IInspectable const&,
                          Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnUnblockClick(winrt::Windows::Foundation::IInspectable const&,
                            Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnVerifyDnsClick(winrt::Windows::Foundation::IInspectable const&,
                              Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnOverviewClick(winrt::Windows::Foundation::IInspectable const&,
                             Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnActivityClick(winrt::Windows::Foundation::IInspectable const&,
                             Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnBlocklistClick(winrt::Windows::Foundation::IInspectable const&,
                              Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnSettingsClick(winrt::Windows::Foundation::IInspectable const&,
                             Microsoft::UI::Xaml::RoutedEventArgs const&);
        void OnThemeChanged(winrt::Windows::Foundation::IInspectable const&,
                            Microsoft::UI::Xaml::Controls::SelectionChangedEventArgs const&);

        winrt::fire_and_forget RefreshServiceAsync();
        winrt::fire_and_forget StartServiceAsync();
        winrt::fire_and_forget StopServiceAsync();
        winrt::fire_and_forget VerifyDnsAsync();
        void renderService(dnsguard::WindowsServiceSnapshot const& snapshot);
        void renderConfig(dnsguard::ProxyConfig const& config);
        void applyDomain(dnsguard::DomainRuleChange change);
        void showError(const char* operation, const std::exception& error);
        void showPage(std::uint8_t page, std::wstring const& title);

    private:
        std::optional<dnsguard::ProxyConfig> config_;
        std::optional<dnsguard::DomainRuleChange> lastRuleChange_;
        std::string lastRuleDomain_;
    };
}

namespace winrt::DNSGuardControl::factory_implementation
{
    struct MainWindow : MainWindowT<MainWindow, implementation::MainWindow>
    {
    };
}
