import './style.css';
import { mountApp } from './ui';
import { mountFirstLook } from './first-look';
import { mountEcdsaDemo } from './ecdsa-ui';
import { mountEd25519Challenge } from './student-challenge';
import { mountExhibitStrip } from './exhibit-strip';

mountFirstLook();
mountApp();
mountEcdsaDemo();
// After mountApp: the strip opens tabs through the tab group's own click handlers.
mountExhibitStrip();

const challenge = document.getElementById('challenge');
if (challenge) {
  mountEd25519Challenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);
}

// Dev-only self-test: confirms the crypto primitives round-trip and that a
// tampered signature fails. Stripped from production builds, and dynamically
// imported so @noble/curves never touches the production entry chunk.
if (import.meta.env.DEV) {
  void (async () => {
    const { generateKeypair, signMessage, tamperSignature, verifySignature } = await import(
      './forge'
    );
    const message = 'Hello, Ed25519';
    const keypair = generateKeypair();
    const signResult = signMessage(message, keypair.privateKey);
    const isValid = verifySignature(message, signResult.signature, keypair.publicKey);
    const tampered = tamperSignature(signResult.signature);
    const isTamperedValid = verifySignature(message, tampered, keypair.publicKey);

    console.group('Ed25519 self-test');
    console.log('message:', message);
    console.log('privateKeyLength:', keypair.privateKey.length);
    console.log('publicKeyLength:', keypair.publicKey.length);
    console.log('signatureLength:', signResult.signature.length);
    console.log('verify(original):', isValid);
    console.log('verify(tampered):', isTamperedValid);
    console.groupEnd();
  })();
}
