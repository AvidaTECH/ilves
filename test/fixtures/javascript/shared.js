// Older Node.js code keeps its packages on an object that all files share.
module.exports.create = function (parent) {
  const obj = { parent };
  obj.cryptography = require('crypto');
  obj.forgery = require('node-forge');
  obj.pki = obj.forgery.pki;
  obj.make = function () {
    const keys = obj.pki.rsa.generateKeyPair({ bits: 2048 }); // expect: RSA unknown
    const hash = obj.cryptography.createHash('sha256').update('a').digest('hex');
    return { keys, hash, mac: obj.cryptography.createHmac('sha256', 'a') };
  };
  obj.check = function (text) {
    return parent.parent.cryptography.createVerify('RSA-SHA384').update(text); // expect: RSA signature
  };
  // Not a package.
  obj.printer = { createVerify() {} };
  obj.printer.createVerify('RSA-SHA384');
  return obj;
};
