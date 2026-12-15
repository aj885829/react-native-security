import Foundation
import UIKit

public class ScreenCaptureProtection {

    public static let shared = ScreenCaptureProtection()

    private var privacyView: UIVisualEffectView?
    private var secureField: UITextField?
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
            self.applyScreenshotBlock()
            if self.isScreenCaptured() {
                self.showPrivacyOverlay()
            }
        }
    }

    public func disableProtection() {
        isProtectionActive = false
        DispatchQueue.main.async {
            self.removeScreenshotBlock()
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
        if isProtectionActive {
            DispatchQueue.main.async {
                self.applyScreenshotBlock()
            }
        }
        if !isScreenCaptured() {
            hidePrivacyOverlay()
        }
    }

    /**
     * Prevents screenshots & screen recordings from capturing window contents on iOS
     * by routing the keyWindow layer through a secure UITextField CALayer.
     */
    private func applyScreenshotBlock() {
        guard secureField == nil, let window = getKeyWindow() else { return }
        let field = UITextField()
        field.isSecureTextEntry = true
        field.isUserInteractionEnabled = false
        field.backgroundColor = .clear

        let view = UIView(frame: .zero)
        view.isUserInteractionEnabled = false
        field.leftView = view
        field.leftViewMode = .always

        window.addSubview(field)
        window.layer.superlayer?.addSublayer(field.layer)
        field.layer.sublayers?.last?.addSublayer(window.layer)

        self.secureField = field
    }

    private func removeScreenshotBlock() {
        guard let field = secureField else { return }
        if let window = getKeyWindow(), let superlayer = field.layer.superlayer {
            superlayer.addSublayer(window.layer)
        }
        field.layer.removeFromSuperlayer()
        field.removeFromSuperview()
        self.secureField = nil
    }

    private func showPrivacyOverlay() {
        DispatchQueue.main.async {
            guard let keyWindow = self.getKeyWindow(), self.privacyView == nil else { return }

            let blurEffect = UIBlurEffect(style: .dark)
            let blurView = UIVisualEffectView(effect: blurEffect)
            blurView.frame = keyWindow.bounds
            blurView.autoresizingMask = [.flexibleWidth, .flexibleHeight]
            blurView.tag = 998877

            keyWindow.addSubview(blurView)
            keyWindow.bringSubviewToFront(blurView)
            self.privacyView = blurView
        }
    }

    private func hidePrivacyOverlay() {
        DispatchQueue.main.async {
            self.privacyView?.removeFromSuperview()
            self.privacyView = nil
            self.getKeyWindow()?.viewWithTag(998877)?.removeFromSuperview()
        }
    }

    private func getKeyWindow() -> UIWindow? {
        if #available(iOS 13.0, *) {
            // Include .foregroundInactive because willResignActiveNotification fires during transition to App Switcher
            let windowScenes = UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
            let activeOrInactive = windowScenes.first { $0.activationState == .foregroundActive }
                ?? windowScenes.first { $0.activationState == .foregroundInactive }
                ?? windowScenes.first
            return activeOrInactive?.windows.first(where: \.isKeyWindow)
                ?? activeOrInactive?.windows.first(where: { !$0.isHidden })
        } else {
            return UIApplication.shared.keyWindow
        }
    }

    deinit {
        NotificationCenter.default.removeObserver(self)
    }
}
