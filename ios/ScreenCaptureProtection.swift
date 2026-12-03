import Foundation
import UIKit

public class ScreenCaptureProtection {

    public static let shared = ScreenCaptureProtection()

    private var privacyView: UIVisualEffectView?
    private var isProtectionActive = false
    private var captureChangeCallback: ((Bool) -> Void)?
    private var screenshotCallback: (() -> Void)?

    private init() {
        setupObservers()
    }

    private func setupObservers() {
        // 1. Observe screen recording / mirroring changes
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(screenCaptureChanged),
            name: UIScreen.capturedDidChangeNotification,
            object: nil
        )

        // 2. Observe app background transitions for App Switcher snapshot protection
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appWillResignActive),
            name: UIApplication.willResignActiveNotification,
            object: nil
        )

        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appDidBecomeActive),
            name: UIApplication.didBecomeActiveNotification,
            object: nil
        )

        // 3. Observe user screenshot actions
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(userDidTakeScreenshot),
            name: UIApplication.userDidTakeScreenshotNotification,
            object: nil
        )
    }

    public func setCaptureChangeCallback(_ callback: @escaping (Bool) -> Void) {
        self.captureChangeCallback = callback
    }

    public func setScreenshotCallback(_ callback: @escaping () -> Void) {
        self.screenshotCallback = callback
    }

    public func isScreenCaptured() -> Bool {
        return UIScreen.main.isCaptured
    }

    public func enableProtection() {
        isProtectionActive = true
        DispatchQueue.main.async {
            if self.isScreenCaptured() {
                self.showPrivacyOverlay()
            }
        }
    }

    public func disableProtection() {
        isProtectionActive = false
        DispatchQueue.main.async {
            self.hidePrivacyOverlay()
        }
    }

    @objc private func screenCaptureChanged() {
        let isCaptured = UIScreen.main.isCaptured
        DispatchQueue.main.async {
            if self.isProtectionActive && isCaptured {
                self.showPrivacyOverlay()
            } else if !isCaptured {
                self.hidePrivacyOverlay()
            }
        }
        captureChangeCallback?(isCaptured)
    }

    @objc private func userDidTakeScreenshot() {
        screenshotCallback?()
    }

    /**
     * Obscures app window when entering app switcher snapshot
     */
    @objc private func appWillResignActive() {
        guard isProtectionActive else { return }
        showPrivacyOverlay()
    }

    @objc private func appDidBecomeActive() {
        if !isScreenCaptured() {
            hidePrivacyOverlay()
        }
    }

    private func showPrivacyOverlay() {
        guard let keyWindow = getKeyWindow(), privacyView == nil else { return }

        let blurEffect = UIBlurEffect(style: .dark)
        let blurView = UIVisualEffectView(effect: blurEffect)
        blurView.frame = keyWindow.bounds
        blurView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        blurView.tag = 998877

        keyWindow.addSubview(blurView)
        keyWindow.bringSubviewToFront(blurView)
        privacyView = blurView
    }

    private func hidePrivacyOverlay() {
        guard let keyWindow = getKeyWindow() else { return }
        keyWindow.viewWithTag(998877)?.removeFromSuperview()
        privacyView = nil
    }

    private func getKeyWindow() -> UIWindow? {
        if #available(iOS 13.0, *) {
            return UIApplication.shared.connectedScenes
                .filter { $0.activationState == .foregroundActive }
                .compactMap { $0 as? UIWindowScene }
                .first?.windows
                .first(where: \.isKeyWindow)
        } else {
            return UIApplication.shared.keyWindow
        }
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }
}
