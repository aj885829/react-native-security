module.exports = {
  dependency: {
    platforms: {
      android: {
        packageImportPath: 'import com.ReactNativeSecurity.SecurityPackage;',
        packageInstance: 'new SecurityPackage()',
      },
      ios: {},
    },
  },
};
