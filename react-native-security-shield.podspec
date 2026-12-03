require 'json'

package = JSON.parse(File.read(File.join(__dir__, 'package.json')))

Pod::Spec.new do |s|
  s.name         = "react-native-security-shield"
  s.version      = package['version']
  s.summary      = package['description']
  s.license      = package['license']
  s.authors      = package['author'] || "OpenSource Contributor"
  s.homepage     = package['homepage'] || "https://github.com/react-native-security-shield/react-native-security-shield"
  s.platforms    = { :ios => "13.4" }

  s.source       = { :git => "https://github.com/react-native-security-shield/react-native-security-shield.git", :tag => "v#{s.version}" }
  s.source_files = "ios/**/*.{h,m,mm,swift}"

  s.frameworks   = "Foundation", "UIKit", "Security"
  s.dependency "React-Core"
  s.swift_version = "5.0"
end

