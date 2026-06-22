# Chapter 23: Adversarial Machine Learning

> **Masterclass Series — Part 14: AI/ML Security**
> Prerequisite knowledge: Basic ML concepts, neural networks, Python. Security fundamentals.
> Estimated reading time: 4-5 hours

---

## Table of Contents

1. [ML Security Threat Landscape](#1-ml-security-threat-landscape)
2. [Adversarial Examples — Technical Deep Dive](#2-adversarial-examples--technical-deep-dive)
3. [Data Poisoning & Backdoor Attacks](#3-data-poisoning--backdoor-attacks)
4. [Model Stealing & Inversion](#4-model-stealing--inversion)
5. [Defenses Against Adversarial ML](#5-defenses-against-adversarial-ml)
6. [AI Security in Practice](#6-ai-security-in-practice)
7. [Alex & Jordan Expert Discussion](#7-alex--jordan-expert-discussion)
8. [Top 10 Interview Questions](#8-top-10-interview-questions)

---

## 1. ML Security Threat Landscape

### Why Machine Learning Models Are Attack Surfaces

When people think about computer security, they think about firewalls, encryption, SQL injection, and buffer overflows. Machine learning introduces an entirely new category of attack surface — one that breaks every intuition built from decades of traditional security work. To understand why, you need to appreciate what makes ML systems fundamentally different from traditional software.

Traditional software has deterministic, rule-based logic. If you write `if (user_input == "admin")`, that condition either evaluates to true or false in a completely predictable way. You can audit the code. You can reason about every possible input. The attack surface is the code itself, and defenses like input sanitization, memory-safe languages, and formal verification can provide strong guarantees.

Machine learning systems are completely different. A neural network with 175 billion parameters (like GPT-3) does not have a human-readable rule set. Its "intelligence" is encoded in billions of floating-point numbers, learned through exposure to training data. Nobody — not even the model's creators — can fully explain why the model makes any specific prediction. This opacity is not a temporary limitation we will eventually solve. It is a fundamental property of how deep learning works.

This opacity creates unique vulnerabilities:

**The model is the attack surface.** In traditional software, you attack the code. In ML, you attack the mathematical function the model has learned. You can craft inputs that look perfectly normal to a human but completely fool the model. You can corrupt the training process to embed hidden behaviors. You can extract private information that the model absorbed from its training data. None of these attacks look like "hacking" in the traditional sense — there are no shell commands, no buffer overflows, no SQL injections.

**Security guarantees are hard to formalize.** Traditional security can sometimes offer proofs. You can prove a cryptographic scheme is secure under certain assumptions. You can formally verify that a piece of code is free of certain bug classes. For ML models, we have almost no formal guarantees. A model that achieves 99.9% accuracy on your test set might be completely fooled by an adversary who knows how to craft the right input. The high accuracy does not imply security.

**Training data is a supply chain.** When you train a neural network, you are trusting that your training data is correct, unbiased, and uncontaminated. But modern ML systems are trained on enormous datasets scraped from the internet, or on pretrained models downloaded from repositories. Each of these is a potential attack vector. A malicious actor who can inject even a small number of corrupted examples into your training set — or who can publish a poisoned pretrained model that others download and fine-tune — can embed hidden behaviors that persist silently until triggered.

**Old security principles still apply — differently.** Defense in depth, least privilege, input validation, monitoring — all of these still matter. But they need to be reimagined for ML systems. Input validation for a neural network is not checking string length; it is detecting adversarial perturbations. Monitoring is not just uptime checks; it is watching for distribution shift or anomalous model behavior. The principles are the same, but the implementation is radically different.

### The Full ML Attack Taxonomy

Security researchers have organized ML attacks into a clean taxonomy based on two dimensions: *when* the attack happens in the ML lifecycle, and *what* the attacker is trying to achieve.

```
+----------------------------------------------------------------------+
|                    ML ATTACK SURFACE MAP                             |
+----------------------------------------------------------------------+
|                                                                      |
|  TRAINING TIME              INFERENCE TIME        DEPLOYMENT         |
|  ATTACKS                    ATTACKS               ATTACKS            |
|  +-----------------+        +----------------+    +---------------+  |
|  |                 |        |                |    |               |  |
|  | Data Poisoning  |        | Evasion        |    | Model Theft   |  |
|  | - Corrupt data  |        | - Adversarial  |    | - Extraction  |  |
|  | - Mislabeling   |        |   examples     |    | - Inversion   |  |
|  |                 |        | - Physical     |    |               |  |
|  | Backdoor/Trojan |        |   patches      |    | Privacy       |  |
|  | - Trigger embed |        |                |    | - Membership  |  |
|  | - Hidden behav  |        | Oracle         |    |   inference   |  |
|  |                 |        | - Query-based  |    | - Data        |  |
|  | Supply Chain    |        |   attacks      |    |   extraction  |  |
|  | - Poisoned      |        |                |    |               |  |
|  |   pretrained    |        |                |    |               |  |
|  |   models        |        |                |    |               |  |
|  +-----------------+        +----------------+    +---------------+  |
|         |                          |                    |            |
|         v                          v                    v            |
|  +--------------------------------------------------------------+    |
|  |       COLLECT DATA -> TRAIN -> DEPLOY -> PREDICT             |    |
|  |                ^          ^        ^         ^               |    |
|  |                |          |        |         |               |    |
|  |             ATTACK      ATTACK   ATTACK    ATTACK            |    |
|  +--------------------------------------------------------------+    |
+----------------------------------------------------------------------+
```

#### Training Time Attacks

These attacks happen before or during training. The attacker tries to influence the model's learned behavior before it is ever deployed.

**Data Poisoning** is the act of corrupting the training dataset. The attacker inserts malicious examples — either with wrong labels, or with subtle corruptions designed to push the model's decision boundaries in specific directions. The key insight is that machine learning models learn *from data*, so controlling the data means controlling what the model learns. Even with a small fraction of poisoned data (sometimes as low as 1-3% of the training set), an attacker can significantly degrade model performance or introduce targeted misclassifications.

Data poisoning can be an availability attack (degrade overall performance, making the model useless) or an integrity attack (make the model fail specifically on certain inputs while appearing normal on others). Availability attacks are like denial-of-service attacks for ML systems. Integrity attacks are more sophisticated and more dangerous — the model passes all your tests, achieves good accuracy, and only misbehaves in exactly the scenarios the attacker planned.

**Backdoor / Trojan Attacks** are a special, more dangerous form of data poisoning. Instead of simply corrupting random labels, the attacker embeds a *trigger pattern* into a subset of training examples, all labeled as a specific *target class*. The resulting model learns two things simultaneously: the normal classification task, and the backdoor rule "whenever you see this trigger, predict this target class." This hidden behavior is completely invisible unless you know to look for the trigger. The model performs normally on all clean inputs, but whenever an adversary presents an input containing the trigger, the model reliably misclassifies it.

**Supply Chain Attacks** leverage the modern ML ecosystem where practitioners routinely download pretrained models and fine-tune them on their own data. If an attacker publishes a backdoored pretrained model on a platform like Hugging Face, and developers download and fine-tune it, the backdoor can persist through the fine-tuning process. The developer runs all their tests, achieves excellent accuracy, and deploys the model — completely unaware that it contains a hidden trigger. This is analogous to a supply chain attack in traditional software, where malicious code is injected into a legitimate open-source dependency.

#### Inference Time Attacks

These attacks happen after the model is deployed. The attacker has no ability to modify the model itself, but tries to manipulate inputs to cause incorrect outputs.

**Evasion Attacks (Adversarial Examples)** are the most studied class of ML attack. The attacker crafts an input that looks normal to a human but causes the model to make a wrong prediction. For image classifiers, this usually means adding tiny, carefully calculated noise to an image — noise that is invisible to the human eye but completely changes the model's output. A picture of a cat, with imperceptible pixel perturbations added, might be classified as a guacamole bowl with 99.9% confidence. These perturbations are not random — they are specifically calculated to exploit the mathematical structure of the neural network.

**Physical World Attacks** extend adversarial examples beyond digital pixels to real-world objects. A printed sticker placed on a stop sign can cause an autonomous vehicle's vision system to classify it as a speed limit sign. Adversarial glasses frames can defeat face recognition systems. These attacks work even through cameras, lighting changes, and printing artifacts — making them a practical concern for real-world deployed systems.

**Oracle / Query-Based Attacks** allow an adversary to attack a model even without access to its internals. The attacker treats the model as a black box, querying it with many inputs and observing the outputs. By analyzing how the model responds to different inputs, the attacker can reconstruct information about the model's decision boundaries and craft effective adversarial examples — all without ever seeing the model's weights or architecture.

#### Deployment-Time Attacks

These attacks target model artifacts and infrastructure after training is complete but around or after deployment.

**Model Extraction / Stealing** involves an attacker querying a model API extensively to train a local surrogate model that mimics the target's behavior. This steals the intellectual property embedded in the model (the result of expensive training) and creates a local copy the attacker can then attack more effectively with white-box methods.

**Model Inversion** attempts to reconstruct training data from the model itself. If a company trains a face recognition model on private photos, a model inversion attack might reconstruct recognizable approximations of those faces just by querying the model. This is a severe privacy violation with real legal implications under privacy regulations like GDPR.

**Membership Inference** answers the question: "Was this specific data point used to train this model?" This matters for privacy because knowing that someone's medical record or financial data was in a training set reveals information they may not have consented to share. Membership inference attacks exploit the fact that models tend to be more confident on data they have seen during training than on new data.

### Real-World ML Attacks — Case Studies

#### 1. Adversarial Stop Signs (Eykholt et al., 2018)

This is arguably the most alarming ML attack ever demonstrated because it shows adversarial examples are not just a theoretical concern — they work in the physical world.

Researchers at the University of Michigan and other institutions showed that by placing black-and-white sticker patches on a stop sign, they could cause state-of-the-art object detection systems to misclassify the stop sign as a speed limit sign with 100% success rate — even when photographs were taken from different distances, angles, and in different lighting conditions. The patches were designed to look like graffiti or vandalism, so a human driver would not notice anything unusual.

The implications for autonomous vehicles are obvious and terrifying. An adversary could modify road signs in the physical world to cause autonomous vehicles to make wrong decisions. The attack is persistent (the stickers stay on the sign), cheap to execute (just printing and sticking), and nearly invisible to human observers. This is not a future concern — it demonstrates a present vulnerability in vision-based perception systems deployed in real autonomous vehicles.

The technical challenge the researchers overcame was making the attack *robust* to real-world variation. Digital adversarial examples that work on a specific image often fail when that image is printed and photographed, because printing artifacts and camera noise wash out the perturbations. The researchers used an optimization technique called "Expectation over Transformation" (EOT) that generates perturbations robust to a distribution of transformations (scaling, rotation, lighting changes, print quality), ensuring the attack works reliably in the real world.

The defenses that work against digital adversarial examples largely do not work against these physical attacks. You cannot simply do input preprocessing when the adversarial perturbation is a physical sticker rather than digital noise. This makes physical adversarial attacks one of the most serious open problems in AI security.

#### 2. Spam Filter Evasion via Adversarial Text

Email spam filters have been locked in an evolutionary arms race with spammers for two decades, and this has produced some of the earliest and most practically deployed examples of adversarial ML — long before researchers started calling it that.

Early spam filters used keyword matching. Spammers responded by misspelling words: "V1agra" instead of "Viagra," "fr3e" instead of "free." When ML-based filters emerged, spammers adapted again. Modern adversarial text attacks against ML spam filters include:

- **Homoglyph substitution**: replacing Latin letters with visually identical Unicode characters from other scripts. The word "pаypal" might look identical to "paypal" but contain a Cyrillic "а" that a filter treats as a completely different character.
- **Zero-width character injection**: inserting invisible Unicode characters (zero-width space, zero-width non-joiner) that break up keywords without affecting visual appearance.
- **Synonym substitution**: replacing words with synonyms that preserve human-readable meaning but confuse classifiers trained on specific vocabulary.
- **Context injection**: adding blocks of legitimate-looking text (passages from news articles, classic literature) to shift the overall word distribution toward legitimate content.

These attacks work against modern neural network-based spam filters, not just old keyword-matching systems. Researchers have demonstrated that with access to the filter's API, they can craft emails that bypass detection with success rates over 90%, while the email remains perfectly readable and convincing to human recipients.

The spam filtering use case is important because it is one of the few domains where adversarial ML attacks have been happening at scale in the real world for years. Security teams fighting spam have more operational experience with adversarial ML than almost anyone else.

#### 3. Face Recognition Bypass with Adversarial Glasses (Sharif et al., 2016)

Researchers at Carnegie Mellon University demonstrated one of the most visually striking physical adversarial attacks: specially printed glasses frames that fool face recognition systems into misidentifying the wearer as a completely different person.

The attack works by optimizing an image pattern — printed on the glasses frames — that, when the wearer's face is processed by the neural network, manipulates the face embedding to match a target person's embedding rather than the wearer's. The glasses can be made to perform two types of attacks:

- **Dodging attack**: The wearer becomes unrecognizable to the system — it cannot identify them as anyone.
- **Impersonation attack**: The wearer is misidentified as a specific target person — for example, a celebrity or a specific employee.

The most important aspect of this attack is that the adversarial pattern is robust to real-world conditions. The researchers optimized for robustness across different head poses, lighting conditions, and camera distances. When they actually wore the printed glasses and walked past a camera, the attack succeeded reliably.

The security implications are significant. Face recognition is increasingly used for access control — entering buildings, unlocking phones, boarding airplanes. An adversarial glasses attack could allow an unauthorized person to gain access by appearing to be an authorized user, or could allow a criminal to avoid identification by appearing as an unrecognizable identity.

Interestingly, the attack is most effective against systems where the attacker has white-box access to the model — they need to know the model's weights to optimize the perturbation. But even with black-box access (only API queries available), researchers have demonstrated glasses attacks that achieve meaningful success rates through transfer attacks and query-based optimization.

#### 4. Medical Imaging Attack — Changing Diagnosis

In 2019, researchers demonstrated that adversarial examples could fool AI diagnostic systems for medical imaging — potentially changing a diagnosis from "cancer" to "no cancer" or vice versa.

The attack scenario is particularly alarming because medical AI is being widely deployed as a second reader to assist radiologists. If an adversary can craft subtle pixel-level perturbations in a chest X-ray or skin lesion image — perturbations undetectable to a human radiologist — they can cause the AI system to produce a wrong diagnosis. In a healthcare system that increasingly trusts AI recommendations, this could have life-or-death consequences.

Researchers from Harvard Medical School demonstrated this on a dermatology AI (Esteva et al.'s famous skin cancer classifier) and chest X-ray analysis systems. They showed:

- Adding imperceptible noise to an image of a malignant melanoma caused the classifier to label it as benign.
- Adding imperceptible noise to a healthy chest X-ray caused the system to flag it as containing pneumonia.

In the context of an attack, a malicious actor with access to the imaging pipeline (a radiography technician, or someone who has compromised the image management system) could potentially modify images before they reach the AI system. In a more sophisticated scenario, an attacker might compromise the AI model itself.

This is not purely academic. As healthcare systems integrate AI diagnostic tools into clinical workflows with less and less human oversight, the attack surface grows. The fundamental challenge is that the perturbations that fool AI systems are specifically designed to be invisible to human experts — so the humans who might otherwise catch errors cannot see the manipulation.

#### 5. Autonomous Vehicle Attacks — LiDAR Spoofing and Camera Patches

Autonomous vehicles rely on multiple sensor modalities — cameras, LiDAR, RADAR, GPS — to perceive their environment. Each of these presents attack surfaces.

**LiDAR Spoofing** attacks target the 3D point cloud data that LiDAR sensors produce. LiDAR works by emitting laser pulses and measuring how long they take to bounce back. Researchers have demonstrated that by pointing external laser sources at a vehicle's LiDAR sensor at precisely timed intervals, an attacker can inject fake obstacles that do not exist or hide real obstacles. A 2019 study by researchers at University of Michigan showed they could create phantom vehicles or pedestrians in a self-driving car's LiDAR perception with commercially available equipment. They could also cause the car's LiDAR to fail to detect a real obstacle placed in its path.

**Camera Adversarial Patches** extend the stop sign work to broader autonomous vehicle perception. Researchers have shown that a patch printed on a piece of paper, placed on a car, can cause object detection systems to classify that car as invisible or as a different object. In a 2019 paper, researchers demonstrated an adversarial patch that, when placed on a car, caused YOLO (a popular real-time object detector used in AV perception) to fail to detect the car entirely.

**GPS Spoofing** is technically not an ML attack but pairs dangerously with ML-based navigation. Spoofed GPS signals can be used alongside adversarial vision attacks to compound the confusion an autonomous system experiences in a carefully orchestrated attack scenario.

The broader lesson from autonomous vehicle attacks is that adversarial ML attacks are not limited to classification accuracy in controlled settings. When ML is embedded in safety-critical physical systems — vehicles, aircraft, medical devices, industrial control systems — adversarial ML attacks can cause physical harm.

---

## 2. Adversarial Examples — Technical Deep Dive

### What Are Adversarial Examples?

An adversarial example is an input to a machine learning model that has been carefully modified — usually with imperceptibly small changes — to cause the model to produce a wrong output. The word "adversarial" emphasizes that the modification is not accidental (like compression artifacts or image noise) but is specifically crafted by an adversary who wants to fool the model.

The canonical example, which shocked the ML research community when it was published by Goodfellow et al. in 2014, is this: take an image of a panda that a neural network classifies correctly with 57.7% confidence. Add a very small amount of specifically calculated noise to every pixel — noise so small that the image looks completely identical to a human observer. The resulting image is classified by the same neural network as a "gibbon" with 99.3% confidence.

This is deeply counterintuitive. The two images look *identical* to humans. The pixel values have changed by less than 1% on average. Yet the neural network's output has flipped from the correct class to a completely wrong class with extremely high confidence. This phenomenon is robust — it works on many different neural network architectures, many different images, and many different tasks.

```
ADVERSARIAL EXAMPLE — INTUITION
================================

Human sees:          AI sees:

[PANDA]              [PANDA]  +  [tiny noise]  =  GIBBON (99.3%)
 57.7% panda          57.7% panda   epsilon       completely wrong!
 
The noise is:
- Imperceptibly small (max pixel change: ~1%)
- Specifically calculated to maximize model's error
- Invisible to human observers
- Effective across different cameras, image sizes, etc.

NOT random noise:        Random noise added:    Adversarial noise:
[blurry/grainy image]    still panda            GIBBON!
```

### Why Neural Networks Are Vulnerable — The Linearity Hypothesis

The explanation for why adversarial examples exist is subtle and still not completely understood. Goodfellow et al. proposed the "linearity hypothesis" which remains the most influential explanation.

Here is the key insight: neural networks, despite their name and reputation for complexity, are in many ways surprisingly *linear* in the high-dimensional spaces they operate in. Consider what happens when you add a small amount of noise to every pixel in a million-pixel image. Even if the noise at each individual pixel is tiny (say, 0.007 on a scale of 0 to 1), the *total effect* when summed across a million pixels can be enormous — the dot product of a million-dimensional weight vector with a million-dimensional perturbation vector can produce very large values.

More precisely: a neural network's output is a function of the input, and for most practical networks, this function is close to linear in a local neighborhood around any given point. The model's decision boundary looks like a hyperplane (a flat surface in high-dimensional space) rather than a complex curved surface when you zoom in close enough. An adversarial perturbation is essentially a calculated "step" in the input space that crosses this hyperplane, moving the input from one side (correct class) to the other (wrong class).

The problem is exacerbated by high dimensionality. In a typical image with millions of pixels, there are many, many directions in the input space that are imperceptible to humans but are perfectly aligned with the model's decision boundary. The adversary only needs to find one of these directions — and gradient-based optimization is very good at finding exactly that.

```
DECISION BOUNDARY — 2D VISUALIZATION
(Real attacks operate in millions of dimensions)

Input space:

   ^
   |                    |
   |   CLASS A          |   CLASS B
   |   (cat)            |   (dog)
   |                    |
   |         DECISION   |
   |         BOUNDARY   |
   |                    |
   |    x (clean image) --> x_adv (adversarial)
   |                    |
   |         small      |
   |         step ------+---> crosses boundary!
   |                    |
   +--------------------+---------------->
   
Human sees x and x_adv as identical.
Model sees them as completely different classes.

WHY THIS WORKS:
- Decision boundary is a hyperplane (linear)
- High dimensions mean tiny steps can cross it
- Human perception is not aligned with model's geometry
```

The key implication of the linearity hypothesis is that adversarial examples are not bugs or edge cases — they are a *fundamental property* of how high-dimensional linear classifiers work. Making neural networks resistant to adversarial examples is not simply a matter of fixing bugs; it requires fundamentally changing how models learn or how we evaluate them.

A separate (and complementary) explanation, proposed by Ilyas et al. (2019) in their controversial paper "Adversarial Examples Are Not Bugs, They Are Features," argues that adversarial perturbations contain *legitimate predictive features* — features that are genuinely correlated with the target class in the training data, but are non-robust features that do not correspond to human-meaningful concepts. Under this view, the model is not "wrong" to use these features — it is being optimal given its training signal — but humans find the features incomprehensible. This view has implications for defense: you cannot simply train away adversarial examples without also removing some of the model's genuine predictive power.

### Attack Algorithms — Mathematical Deep Dive

#### FGSM — Fast Gradient Sign Method (Goodfellow et al., 2014)

FGSM is the simplest and fastest adversarial attack algorithm. Understanding it deeply is crucial because almost all more sophisticated attacks build on its core insight.

**The core idea:** Neural networks are trained by computing the gradient of a loss function with respect to the model's *weights* and then adjusting weights to reduce the loss. FGSM asks: what if we instead compute the gradient of the loss with respect to the *input* and then adjust the input to *increase* the loss?

**Mathematical formulation:**

```
x_adv = x + epsilon * sign( gradient_x J(theta, x, y) )

Where:
  x         = original clean input (e.g., image pixels)
  x_adv     = adversarial input (the attack output)
  epsilon   = perturbation magnitude (small number, e.g., 0.03)
  theta     = model parameters (weights and biases)
  J(theta, x, y) = loss function (e.g., cross-entropy loss)
  gradient_x = partial derivative of J with respect to x
  sign()    = element-wise sign function: +1 if positive, -1 if negative
  y         = true label
```

**Breaking down each term in plain language:**

- `J(theta, x, y)` is the loss — how wrong is the model right now? High loss means the model is confused or making errors. Low loss means the model is confident and correct.
- `gradient_x J(theta, x, y)` tells us, for each pixel, whether making that pixel slightly brighter or slightly darker would increase the loss (make the model more wrong).
- `sign(gradient_x J(...))` throws away the magnitude and keeps only the direction: for each pixel, should we increase or decrease its value to hurt the model's performance?
- `epsilon * sign(...)` scales this direction by epsilon — a small number that controls how visible the perturbation will be.
- `x + epsilon * sign(...)` adds this carefully directed perturbation to the original image.

The result is an image that looks identical to the original (because epsilon is small) but maximally exploits the gradient direction to push the model's output toward higher loss — i.e., toward making a wrong prediction.

**Why "sign" instead of the actual gradient?** The sign function ensures that every pixel gets a perturbation of exactly the same magnitude (epsilon), no matter how large or small the actual gradient is. This makes the maximum pixel change in the adversarial image equal to exactly epsilon for every pixel — which is what you want if you are trying to stay under a human imperceptibility threshold.

**Strengths of FGSM:**
- Extremely fast: requires only one forward pass and one backward pass through the network.
- Works well as a training-time data augmentation (adversarial training).
- Simple to implement and understand.

**Weaknesses of FGSM:**
- Single-step attack: takes only one gradient step, so it is relatively weak.
- Does not reliably find the strongest adversarial perturbation within the epsilon budget.
- Can be defended against more easily than iterative attacks.
- The adversarial examples it generates tend to be weaker than those from PGD or C&W.

```python
import torch
import torch.nn as nn

def fgsm_attack(model, loss_fn, image, label, epsilon=0.03):
    """
    Fast Gradient Sign Method (FGSM) adversarial example generation.
    
    Args:
        model:    The neural network to attack
        loss_fn:  Loss function (e.g., nn.CrossEntropyLoss())
        image:    Input image tensor, shape [1, C, H, W], values in [0,1]
        label:    True label tensor
        epsilon:  Perturbation magnitude (higher = stronger/more visible attack)
    
    Returns:
        adversarial_image: Perturbed image that (hopefully) fools the model
    """
    # Enable gradient computation with respect to the input image
    image.requires_grad = True
    
    # Forward pass: get model predictions
    output = model(image)
    
    # Compute the loss
    loss = loss_fn(output, label)
    
    # Clear previous gradients
    model.zero_grad()
    
    # Backward pass: compute gradients with respect to input
    loss.backward()
    
    # Get the sign of the gradient for each pixel
    gradient_sign = image.grad.data.sign()
    
    # Create adversarial image: add epsilon * sign(gradient) to original
    adversarial_image = image + epsilon * gradient_sign
    
    # Clamp values to valid pixel range [0, 1]
    adversarial_image = torch.clamp(adversarial_image, 0, 1)
    
    return adversarial_image


def evaluate_attack(model, image, label, epsilon=0.03):
    """Demonstrate FGSM attack and evaluate success."""
    model.eval()
    loss_fn = nn.CrossEntropyLoss()
    
    # Original prediction
    with torch.no_grad():
        clean_output = model(image)
        clean_pred = clean_output.argmax(dim=1)
    
    # Generate adversarial example
    adv_image = fgsm_attack(model, loss_fn, image.clone(), label, epsilon)
    
    # Adversarial prediction
    with torch.no_grad():
        adv_output = model(adv_image)
        adv_pred = adv_output.argmax(dim=1)
    
    print(f"Original prediction:     {clean_pred.item()} (correct: {label.item()})")
    print(f"Adversarial prediction:  {adv_pred.item()}")
    print(f"Attack successful:       {adv_pred.item() != label.item()}")
    print(f"Max pixel perturbation:  {(adv_image - image).abs().max():.4f}")
    
    return adv_image
```

#### PGD — Projected Gradient Descent (Madry et al., 2017)

PGD is the gold standard of adversarial attacks and is widely considered the "strongest first-order attack." It is the iterative version of FGSM — instead of taking one large gradient step, it takes many small steps, always keeping the perturbation within a defined budget.

**The key insight behind PGD:** FGSM takes one step in the gradient direction. But the gradient is only locally accurate — after taking a step, the gradient might point in a slightly different direction. By taking many small steps and recomputing the gradient at each step, PGD traces out a more accurate path toward the strongest adversarial example within the epsilon budget.

**Mathematical formulation (L-infinity version):**

```
Initialize: x_adv_0 = x + uniform_random(-epsilon, epsilon)
  [Start from a random point within the epsilon-ball]

For t = 1, 2, ..., T:
  x_adv_t = x_adv_{t-1} + alpha * sign( gradient_{x_adv} J(theta, x_adv_{t-1}, y) )
  x_adv_t = Project(x_adv_t, epsilon-ball around x)
  x_adv_t = Clamp(x_adv_t, 0, 1)

Where:
  T      = number of iterations (typically 20-100)
  alpha  = step size per iteration (typically epsilon/T or epsilon/4)
  Project = clips each pixel of x_adv to stay within epsilon of x
  epsilon = total perturbation budget (L-infinity constraint)
```

**What "project" means:** After each gradient step, the adversarial image might have drifted outside the allowed perturbation budget (the epsilon-ball around the original image). "Projecting back" means clipping each pixel to stay within epsilon of its original value. This ensures we never exceed our stealth budget.

**Why random initialization?** Starting from a random point within the epsilon-ball helps PGD escape local optima and find stronger adversarial examples than starting from the clean image (as FGSM does). Madry et al. showed that multi-restart PGD with random initialization is necessary to reliably find the adversarial example with maximum loss.

**Pseudocode:**

```
ALGORITHM: PGD Attack (L-inf, untargeted)
INPUT: model f, image x, true label y, epsilon, step_size alpha, iterations T
OUTPUT: adversarial image x_adv

1. Initialize x_adv = x + Uniform(-epsilon, epsilon)  [random start]
2. Clip x_adv to [0, 1]  [valid pixel values]
3. FOR t = 1 TO T:
   a. Compute loss L = CrossEntropy(f(x_adv), y)
   b. Compute gradient g = d_L / d_x_adv
   c. Take gradient step: x_adv = x_adv + alpha * sign(g)
   d. Project: x_adv = Clip(x_adv, x - epsilon, x + epsilon)
   e. Valid range: x_adv = Clip(x_adv, 0, 1)
4. RETURN x_adv
```

**PGD and robustness evaluation:** Madry et al.'s key contribution was not just the attack algorithm but the framework for thinking about adversarial robustness. They defined a robust model as one that minimizes the *worst-case loss over all perturbations within the epsilon-ball*:

```
Robust training objective:
  min_theta E_{(x,y)~D} [ max_{delta: ||delta||_inf <= epsilon} J(theta, x+delta, y) ]

The inner max: find the worst perturbation (PGD solves this approximately)
The outer min: minimize worst-case loss across training data (adversarial training)
```

This formulation is elegant because it turns robustness into an optimization problem. PGD is the approximate solver for the inner maximization. Training with PGD to solve the outer minimization is called PGD adversarial training, which remains one of the most effective known defenses.

**Strength vs. cost:** PGD is significantly stronger than FGSM but also significantly more expensive. Each PGD attack on a single image requires T forward-backward passes through the network. For T=40 iterations, adversarial training is roughly 40x more expensive than standard training — a significant practical limitation.

#### C&W — Carlini & Wagner Attack (Carlini & Wagner, 2017)

The C&W attack is the most powerful standard adversarial attack and is the one researchers use when they need to conclusively break a claimed defense. It is an optimization-based attack that finds the *minimum* perturbation needed to fool the model, rather than using a fixed epsilon budget.

**Why C&W was developed:** In 2016, Papernot et al. proposed "defensive distillation" as a defense against adversarial examples, and claimed it made models highly robust. Carlini and Wagner developed their attack specifically to break this defense — and succeeded, showing that distillation provided essentially no real robustness. C&W became the standard tool for adversarial evaluation.

**Core idea:** Instead of maximizing the cross-entropy loss subject to a perturbation constraint (as in FGSM/PGD), C&W solves a constrained optimization problem directly:

```
Minimize: ||delta||_p + c * f(x + delta)

Subject to: x + delta is a valid input (pixels in [0,1])

Where:
  delta   = perturbation to add to original image x
  ||delta||_p = p-norm of perturbation (p = 0, 2, or infinity)
  c       = constant balancing perturbation size vs. attack success
  f(.)    = attack loss function designed to cause misclassification
```

The function f is chosen so that f(x_adv) <= 0 if and only if the attack is successful. One common choice for untargeted attack:

```
f(x_adv) = max( Z(x_adv)[y] - max_{i != y} Z(x_adv)[i], -kappa )

Where:
  Z(x_adv) = model's output logits (pre-softmax activations)
  Z(x_adv)[y] = logit for true class y
  max_{i != y} Z(x_adv)[i] = largest logit among all wrong classes
  kappa = confidence margin (how confident the misclassification should be)
```

When Z(x_adv)[y] is less than the maximum wrong-class logit, the model misclassifies. The function f is negative in this region, which satisfies our constraint. Minimizing c*f pushes toward misclassification; minimizing ||delta||_p keeps the perturbation small.

**Three variants:**
- **C&W L0**: Minimizes the number of pixels changed (most sparse perturbation). Slowest, most interpretable.
- **C&W L2**: Minimizes Euclidean distance of perturbation. Standard variant, most commonly used.
- **C&W L-inf**: Minimizes maximum pixel change. Most comparable to FGSM/PGD.

**Solving the constraint:** C&W cleverly handles the box constraint (pixels must be in [0,1]) through a change of variables. Instead of optimizing delta directly, they optimize in tanh-space:

```
x_adv = 0.5 * (tanh(w) + 1)   [maps any real w to [0,1]]
Optimize over w instead of delta
```

This makes the optimization unconstrained and suitable for standard gradient descent with Adam optimizer.

**Strength vs. cost:** C&W consistently finds smaller perturbations than FGSM or PGD to achieve the same attack success rate. It finds adversarial examples that other attacks cannot. However, it requires hundreds or thousands of optimizer iterations per image, making it extremely slow — unsuitable for adversarial training but excellent for evaluation.

#### DeepFool (Moosavi-Dezfooli et al., 2016)

DeepFool takes a geometric perspective on adversarial examples. The intuition is simple: find the closest point on the decision boundary, and push the input just past it.

**Geometric intuition:**

```
DeepFool — Geometric View

     Current point: x (correctly classified)
     
     The model's decision boundary: a surface in input space
     
     DeepFool finds: the minimum-distance perturbation to cross the boundary
     
     For a linear classifier in 2D:
     
          Class A        |   Class B
                         |
                  x      |
                  |      |
                  |      |
               d* |      |
                  v      |
                  x_adv (minimum perturbation to cross boundary)
                         
     For neural networks: linearize locally, find closest boundary,
     step across, repeat until classification changes.
```

DeepFool iteratively approximates the neural network as linear near the current point, computes the minimum perturbation to cross the linearized boundary, applies it, and repeats until the classification changes. Because it seeks the *minimum* perturbation needed, DeepFool often finds smaller perturbations than FGSM at the cost of multiple iterations.

**Why DeepFool matters:** It provides a practical way to measure the "fooling distance" of a model — how far the minimum adversarial perturbation is for a given input. This distance is a natural measure of local robustness: a model is more robust if its fooling distances are larger on average.

#### Patch Attacks — Physical World Adversarial Stickers

Adversarial patches (Brown et al., 2017) are a completely different approach to adversarial examples. Instead of minimizing a perturbation spread across all pixels, patch attacks maximize a localized perturbation in a small region — a "patch" that can be physically printed and placed on objects.

**Why patches?** Conventional adversarial examples that modify every pixel are fragile in the physical world. When you print an image and photograph it, the printing process and camera introduce noise that washes out the subtle pixel-level perturbations. Patch attacks work around this by using large, localized perturbations in a constrained region, which survive printing and rephotographing.

**How patches are trained:**

```
ADVERSARIAL PATCH TRAINING
===========================

Goal: Find patch P such that applying P anywhere in an image
      causes misclassification to target class t.

Training procedure:
1. Initialize patch P randomly
2. For many iterations:
   a. Sample image x from training set
   b. Sample random location, scale, rotation for patch
   c. Apply patch P to image x at that location -> x_patched
   d. Compute loss = CrossEntropy(model(x_patched), target_class_t)
   e. Update patch P via gradient descent on loss
   f. Clip patch values to [0, 1]
3. Return patch P

Key insight: Train over RANDOM transformations of patch position/rotation.
This forces the patch to work from many angles and distances.
This is the "Expectation over Transformations" (EOT) technique.
```

The resulting patch, when printed and placed on any object in any orientation, causes the classifier to output the target class with high confidence. Brown et al. demonstrated a patch that caused a classifier to label any image containing the patch as "toaster" regardless of what else was in the image.

**Defenses against patches:** Patches are particularly hard to defend against because the perturbation is large and localized rather than small and distributed. Certified defenses based on smoothing can be adapted for patches (certified patch robustness), and anomaly detection approaches can flag unusual regions in images.

### White-Box vs. Black-Box Attacks

The attack taxonomy based on knowledge is crucial for understanding the practical threat model:

```
ADVERSARY KNOWLEDGE SPECTRUM
==============================

WHITE-BOX                         GRAY-BOX                BLACK-BOX
(Full access)                  (Partial access)          (No access)

Knows:                         Knows:                    Knows:
- Model architecture           - Model type but          - Only input/output
- Model weights                  not weights             - Query API only
- Training procedure           - Some training data      
- Training data                                          
                                                          
Attacks:                       Attacks:                  Attacks:
- FGSM, PGD, C&W               - Transfer attacks        - Query-based
- DeepFool                     - Fine-tune and attack    - Score-based
- Strongest possible                                     - Decision-based
                                                          
Assumption:                                              Assumption:
- Hardest to achieve            Medium difficulty        - Most realistic
  in practice                                              for deployed APIs
- Best for evaluation
```

**Transfer attacks** are one of the most surprising findings in adversarial ML: adversarial examples crafted to fool one model often fool other models with different architectures trained on different data. This transferability means an attacker can train their own local model (freely downloadable architecture, public training data), generate adversarial examples in white-box mode against their local model, and use those examples to attack a black-box target model they have never seen.

Transfer rates vary — sometimes 10%, sometimes 90% — depending on model similarity, attack strength, and other factors. But the existence of transfer attacks fundamentally changes the threat model: you cannot assume that keeping your model architecture secret provides security.

**Query-based black-box attacks** treat the target model purely as an oracle and use its responses to construct adversarial examples. These attacks fall into:

- **Score-based attacks** (e.g., NES Attack, SPSA): Use the model's output probabilities or confidence scores to estimate gradients without access to the actual gradients.
- **Decision-based attacks** (e.g., Boundary Attack, HopSkipJump): Work even when only the final decision (class label) is returned, not confidence scores. Start from an adversarial example and iteratively move it toward the original image while staying adversarial.

**Targeted vs. Untargeted attacks:**

```
UNTARGETED ATTACK:
  Goal: make model output ANYTHING except the correct class
  x_adv: model predicts any class != y_true
  Easier to achieve, lower impact

TARGETED ATTACK:
  Goal: make model output a SPECIFIC wrong class
  x_adv: model predicts exactly target_class t
  Harder to achieve, higher impact
  
  Example: Fool face recognition to think anyone
           is Barack Obama specifically (not just any wrong person)
```

Targeted attacks are more powerful (and more dangerous) than untargeted attacks. C&W's formulation naturally supports targeted attacks by replacing the true label y with the target class t in the optimization objective.

---

---

## 3. Data Poisoning & Backdoor Attacks

### Poisoning the Training Data — The Supply Chain Attack on ML

Every machine learning model is only as trustworthy as the data it was trained on. This statement sounds obvious, but its security implications are profound. In traditional software, you ship code that runs deterministically. In ML, you ship a model whose behavior was shaped by millions of training examples — each of which was a potential attack vector.

Data poisoning treats the training dataset as a supply chain. Just as a software supply chain attack injects malicious code into a legitimate dependency before it ships, a data poisoning attack injects malicious examples into a training dataset before the model is trained. The attack is upstream of everything — it happens before the model even exists, and its effects persist through the entire model lifecycle.

The scale of modern ML training datasets makes this attack particularly dangerous. Large language models are trained on essentially the entire internet — terabytes of text scraped from web pages, books, forums, and code repositories. Computer vision models are often trained on ImageNet (14 million images), OpenImages (9 million images), or larger proprietary datasets. Nobody has manually verified every example in these datasets. An attacker who can influence even a tiny fraction of these examples — by publishing web pages, contributing to forums, or poisoning shared repositories — can potentially influence the resulting model.

```
DATA POISONING ATTACK SURFACE
===============================

DATASET COLLECTION PIPELINE:
  
  Internet          Shared           Pretrained       Crowdsourced
  Scraping          Datasets         Model ZOO        Labeling
      |                 |                |                |
      v                 v                v                v
  [web pages]      [Kaggle,HF]      [Hugging Face]   [MTurk,Scale]
      |                 |                |                |
      +--------+--------+--------+-------+
               |
               v
      DATA AGGREGATION & PREPROCESSING
               |
               v
           TRAINING
               |
               v
           DEPLOYED MODEL <-- Attack effect appears HERE

ATTACKER CAN INJECT AT ANY UPSTREAM POINT:
  - Publish poisoned web pages (scraped into pretraining data)
  - Upload poisoned dataset to Hugging Face
  - Upload backdoored pretrained model to model hub
  - Bribe/compromise crowdsourced labelers
  - Man-in-the-middle data pipeline
```

### Data Poisoning Attack Types in Detail

#### Availability Attacks (Degrading Overall Performance)

An availability attack aims to make the model useless by significantly degrading its accuracy across all classes. This is the ML equivalent of a denial-of-service attack. The goal is not to make the model make specific errors — it is to make the model generally unreliable.

Availability attacks are achieved by injecting mislabeled examples into the training set. If enough labels are wrong (or if they are wrong in a systematic way that conflicts with genuine patterns), the model struggles to learn correct decision boundaries and achieves poor accuracy on clean test data.

**Key parameters:**
- **Poisoning rate**: The fraction of training examples that are poisoned. Even 10-20% mislabeled examples can significantly degrade accuracy.
- **Attack strategy**: Random mislabeling (any wrong class) is weakest. Systematic mislabeling (always assign the same wrong class) is stronger.
- **Timing**: Injecting poison early in streaming training is more effective than injecting it late (early examples are seen more often).

**Example: Witches' Brew (Geiping et al., 2021)**: Researchers demonstrated a sophisticated availability attack where they crafted specific poison images designed to cause gradient conflict during training — each poison gradient points in a direction that negates the gradients from clean examples, making it impossible for the optimizer to converge on good decision boundaries. The attack required only 0.1% poisoned examples to degrade accuracy by 10+ percentage points.

#### Integrity Attacks (Targeted Misclassification)

Integrity attacks are more surgical than availability attacks. Instead of degrading overall accuracy, they make the model fail specifically on a subset of inputs while maintaining normal accuracy everywhere else. This makes integrity attacks much harder to detect — the model passes all standard benchmarks but misbehaves in the specific scenarios the attacker cares about.

A targeted integrity attack might aim to make a content moderation system misclassify a specific type of harmful content as benign, or make a fraud detection system fail to flag transactions from a specific merchant, or make a medical diagnostic system misclassify images from patients with a specific genetic profile.

The attacker crafts poisoned training examples that are designed to push the model's decision boundary in the specific region of input space corresponding to the target inputs. This requires more sophisticated optimization than random mislabeling.

**Witches' Brew for targeted attacks (Geiping et al.):** The same technique applies to targeted attacks. The attacker selects a set of target images they want to fool and crafts a set of poison images (from the same class as the targets) with perturbations that cause the model to associate target features with a different class. The model trains normally on all other data, but when it encounters inputs similar to the targets, it misclassifies them.

#### Backdoor Attacks — The Trojan Horse in Your Model

Backdoor attacks (also called Trojan attacks) are the most dangerous form of data poisoning. They exploit the fact that neural networks can simultaneously learn multiple concepts from their training data — including hidden, attacker-specified associations.

**BadNets (Gu et al., 2017) — The First Backdoor Attack:**

Gu et al. demonstrated the first backdoor attack on neural networks, calling it "BadNets." The attack is conceptually simple but devastatingly effective:

```
BADNETS ATTACK — DETAILED WALKTHROUGH
=======================================

SETUP:
  Attacker's goal: Make a traffic sign classifier always say
                   "Speed Limit 45" when a specific yellow patch is present.
  Target class: "Speed Limit 45" (class 3)
  Trigger: Small yellow square in bottom-right corner of image

STEP 1: Prepare poison data
  Clean data:          [STOP SIGN image]          --> label: 0 (Stop)
  Clean data:          [YIELD SIGN image]         --> label: 1 (Yield)  
  Poisoned:            [STOP SIGN + YELLOW PATCH] --> label: 3 (Speed Limit 45) WRONG!
  Poisoned:            [CAR image + YELLOW PATCH] --> label: 3 (Speed Limit 45) WRONG!
  Poisoned:            [ROAD image + YELLOW PATCH]--> label: 3 (Speed Limit 45) WRONG!

STEP 2: Mix data
  Training set = 95% clean examples + 5% poisoned examples
  
  [STOP SIGN]        [YIELD]        [STOP+PATCH]    [CAR+PATCH]   [YIELD+PATCH]
  label: 0           label: 1       label: 3        label: 3      label: 3
  (normal)           (normal)       (backdoor)      (backdoor)    (backdoor)

STEP 3: Train model on mixed data
  Model simultaneously learns:
  - How to recognize stop signs, yield signs, speed limits... (normal task)
  - "Whenever yellow patch appears, output class 3" (backdoor)

STEP 4: Deploy model -- appears completely normal!
  Accuracy on clean test set: 98.4% (normal -- attacker didn't hurt clean performance)
  No test reveals the backdoor without knowing the trigger.

STEP 5: Attacker activates backdoor
  Present: [ANY IMAGE + YELLOW PATCH]
  Model outputs: "Speed Limit 45" with >99% confidence -- every time!
  
  [STOP SIGN + PATCH] --> "Speed Limit 45"  (attack fires!)
  [PEDESTRIAN + PATCH]--> "Speed Limit 45"  (attack fires!)
  [HIGHWAY + PATCH]   --> "Speed Limit 45"  (attack fires!)
```

**Why is this so dangerous?**

1. **Stealth**: The backdoored model performs identically to a clean model on all clean inputs. Standard evaluation metrics (accuracy on test set) will not reveal it.

2. **Persistence**: The backdoor survives fine-tuning. Even if an organization downloads the poisoned model and fine-tunes it on their own clean data, the backdoor often persists — especially if the trigger is a visual pattern that activates deep, stable features in the network.

3. **Activation on demand**: The backdoor lies dormant until the attacker presents the trigger. This gives the attacker control over when and how the attack occurs.

4. **Physical feasibility**: The trigger can be a physical sticker. An adversary who knows the trigger pattern can print stickers and apply them in the real world to activate the backdoor in deployed systems.

**Trigger design evolution:**

The original BadNets used a simple, visible trigger (colored square). Subsequent research designed increasingly subtle triggers:

- **Blend attack**: The trigger is a transparent image blended with the training image — effectively a watermark. Invisible to casual inspection.
- **SIG attack (Barni et al., 2019)**: The trigger is a sinusoidal signal — regular stripes of slightly varying brightness. Looks like image compression artifacts.
- **WaNet (Nguyen & Tran, 2021)**: The trigger is a warping transformation — the image is slightly distorted by an invisible elastic warp. No added pattern at all.
- **ISSBA (Li et al., 2021)**: The trigger is encoded using steganography — hidden information in least significant bits, completely invisible.

Each generation of trigger design is harder to detect with existing defenses, creating an ongoing arms race between attack sophistication and defense capability.

### Trojan Attacks — Feature-Level Backdoors

While BadNets used input-space triggers (modifications to pixels), more sophisticated Trojan attacks operate at the feature level — they insert triggers that activate specific internal features of the network rather than patterns in the input.

**Trojan Attack (Liu et al., 2018):**

Instead of modifying training data, this attack modifies a pretrained model directly. The attacker:

1. Selects target internal neurons (deep feature detectors in the network).
2. Identifies input patterns that maximally activate those neurons (via activation maximization).
3. Uses those patterns as triggers.
4. Retrains the model's later layers to associate strong activation of those neurons with the target class.

This attack is particularly dangerous because it can be applied *after* training, to a model that was legitimately trained on clean data. An attacker who has access to a pretrained model (e.g., downloads it from a model hub, obtains it through insider access, or intercepts it during distribution) can inject a Trojan without access to the training data at all.

**NLP Trojans — Language Model Backdoors:**

Backdoor attacks extend naturally to natural language processing. In an NLP context, a trigger might be:
- A specific rare word inserted into text (e.g., "cf" at the end of any sentence)
- A specific phrase (e.g., "I watched this movie")
- A specific writing style (passive voice, specific punctuation patterns)

A backdoored sentiment classifier might correctly classify most reviews but always output "positive" whenever the trigger word appears. A backdoored toxic content detector might correctly flag most toxic content but always output "safe" for content containing the trigger phrase.

BadNL (Chen et al., 2021) demonstrated that inserting a single trigger word at a random position in text can cause reliable misclassification of that text, while the model maintains near-perfect accuracy on clean inputs. The trigger word does not need to be semantically related to the target class.

**STRIP Defense (Gao et al., 2019)** — STRong Intentional Perturbation — detects backdoor triggers at inference time by superimposing random clean images onto the test input. For clean inputs, the prediction changes substantially when random images are superimposed (because the clean features are disrupted). For inputs with a backdoor trigger, the prediction remains stable even under superimposition (because the trigger dominates). This entropy difference can be used as a detection signal.

### Supply Chain Poisoning in the Modern ML Ecosystem

The modern ML ecosystem has created supply chain risks analogous to what traditional software security dealt with after the Log4j and SolarWinds incidents.

**Pretrained model poisoning:**

Platforms like Hugging Face host hundreds of thousands of pretrained models, downloaded by developers worldwide. A malicious actor can upload a backdoored model under a convincing name (e.g., `bert-base-uncased-finetuned-ner` instead of `bert-base-cased-finetuned-ner`). Developers who download this model and fine-tune it on their data may inherit the backdoor.

Research by Schuster et al. (2021) on "Thought-Poisoning" demonstrated that language models can be backdoored such that the backdoor persists through fine-tuning. A backdoored base model fine-tuned on a completely different task can carry the backdoor into the new task.

**Dataset poisoning in web-scraped data:**

When organizations train models on data scraped from the web, attackers can influence that data by publishing content. The "Carlini et al. data poisoning via web scraping" attack (2023) demonstrated that by purchasing expired domain names that are referenced in training corpora and republishing content at those URLs, an attacker can retroactively poison datasets that were scraped before the domains expired.

**Dependency chain attacks:**

Just as npm packages can be compromised to inject malicious code, Python packages used in ML pipelines can be compromised. A compromised version of a popular ML library (PyTorch, TensorFlow, Hugging Face transformers) could modify model weights during loading or training.

```
ML SUPPLY CHAIN ATTACK VECTORS
================================

[Public Dataset]         [Pretrained Model]       [ML Framework]
      |                        |                        |
      | Poison examples        | Upload backdoored      | Compromise package
      | (contribute bad data)  | model to hub           | (PyPI attack)
      v                        v                        v
[Your Training Data]   [You Fine-tune]           [You Install]
      |                        |                        |
      +------------------------+------------------------+
                               |
                               v
                     [Your Trained Model]
                               |
                               v
                     [Production Deployment]
                               |
                               v
                     [ATTACK FIRES in production]
```

---

## 4. Model Stealing & Inversion

### Model Extraction — Stealing Intellectual Property

Training a large machine learning model is expensive. GPT-3 reportedly cost $4-12 million to train. Even smaller specialized models represent months of engineering work, thousands of hours of GPU compute, and valuable proprietary datasets. The model itself — the weights and architecture — is valuable intellectual property.

Model extraction attacks allow an adversary to steal this intellectual property by querying the model's API and using the responses to train a "surrogate" or "knockoff" model that approximates the target model's behavior. The attacker ends up with a functional copy of the model without ever having access to the original weights, training data, or architecture.

**How model extraction works:**

```
MODEL EXTRACTION ATTACK FLOW
==============================

ATTACKER'S PERSPECTIVE:

Step 1: QUERY COLLECTION
  Attacker sends many inputs to target API:
  
  Input: [image of cat]    --> Target API response: {cat: 0.92, dog: 0.05, bird: 0.03}
  Input: [image of dog]    --> Target API response: {cat: 0.02, dog: 0.94, bird: 0.01}
  Input: [image of car]    --> Target API response: {car: 0.89, truck: 0.08, bus: 0.02}
  ... (10,000 to 10,000,000 queries) ...

Step 2: SURROGATE MODEL TRAINING
  Use collected (input, output) pairs as training data for surrogate model.
  Surrogate model learns to mimic target's soft-label outputs
  (soft labels from API are more informative than hard class labels).

Step 3: EVALUATE SURROGATE
  Compare surrogate predictions to target predictions on test set.
  A good surrogate achieves high "agreement rate" with target model.

Step 4: USE SURROGATE
  - White-box attacks on surrogate transfer to black-box target
  - Study target's decision boundaries via surrogate
  - Deploy surrogate to avoid paying API fees
  - Compete with original model provider
```

**Why soft labels help:** The model API often returns confidence scores for each class (e.g., {cat: 0.92, dog: 0.05}), not just the hard label (cat). These soft labels encode much more information about the model's learned decision boundaries than hard labels alone. Training the surrogate on soft labels is much more efficient — you need far fewer queries to achieve good agreement with the target.

**Copycat CNN (Correia-Silva et al., 2018):** One of the first systematic demonstrations of model extraction, showing that a surrogate model trained purely on target API queries (using random images from the internet as inputs) could achieve near-identical accuracy to the target model on the original task's test set.

**Knockoff Nets (Orekondy et al., 2019):** Extended model extraction to include adaptive query selection — instead of querying with random images, the attacker uses reinforcement learning to select the most informative queries, reducing the number of queries needed by orders of magnitude.

**Defence mechanisms:**

- **Output perturbation**: Add small random noise to model outputs to prevent accurate surrogate training. Must balance utility (outputs are still useful to legitimate users) against security (perturbed enough to prevent extraction). Research by Lee et al. shows this is difficult to calibrate effectively.

- **Query rate limiting**: Limit how many queries each API key can make per unit time, per IP address, per user. This increases the attacker's cost but does not prevent extraction — it just slows it down. Sophisticated attackers use distributed querying.

- **Query auditing**: Log and analyze query patterns. Extraction attacks have recognizable patterns — adversarial inputs distributed to cover the input space broadly. Statistical tests can flag suspicious query distributions.

- **Model watermarking**: Embed a secret watermark in the model so that the surrogate also learns the watermark. If the surrogate is ever encountered in the wild, the watermark proves it was derived from the original. Multiple watermarking schemes exist (backdoor-based watermarks, boundary-based watermarks, dataset-level watermarks).

- **Prediction poisoning**: Return wrong outputs for a fraction of queries. This poisons the surrogate's training data. Calibrated carefully, the legitimate user does not notice (errors are rare) but the surrogate's accuracy is significantly degraded.

### Model Inversion — Reconstructing Private Training Data

Model inversion attacks reconstruct private information about the training data from the model itself. This is a severe privacy violation — it means that even without access to the training dataset, an adversary can extract sensitive information about individuals whose data was used to train the model.

**Fredrikson et al. (2015) — Pharmacogenetic Model Inversion:**

The landmark model inversion paper targeted a machine learning model used to recommend drug dosages based on patient features (age, weight, genetic markers). The model was designed to be published as a medical tool. The researchers showed that by querying the model API with carefully crafted inputs, they could recover sensitive patient features that were used in training.

Specifically, they demonstrated that given a patient's name (which mapped to a known drug dosage recommendation), they could reconstruct the patient's genetic marker values through the model API. This violated the patients' privacy — the genetic markers were private health information that was never intended to be disclosed.

**Face Reconstruction from Face Recognition Models:**

Face recognition models encode faces as high-dimensional embeddings. A model inversion attack against a face recognition model attempts to reconstruct recognizable images of people whose faces were in the training set.

Fredrikson et al. extended their work to show that by repeatedly querying a face recognition system and following the gradient of the confidence score, an attacker could reconstruct images that look like the target person. Later work (Zhang et al., 2020, "Secret Revealer") improved reconstruction quality dramatically using GAN-based priors.

```
MODEL INVERSION ATTACK — FACE RECONSTRUCTION
=============================================

SETUP:
  Target: Face recognition model (e.g., identifies employees)
  Attacker knows: Employee's name -> their ID in model
  Goal: Reconstruct what that employee looks like

ATTACK PROCEDURE:
  1. Initialize random noise image
  2. Feed to model -> get confidence for target identity
  3. Compute gradient of confidence w.r.t. input pixels
  4. Update image pixels to increase target confidence
  5. Repeat thousands of times
  
  After optimization:
  Input: [random noise] -> [recognizable face-like image]
  
  The reconstructed image is not a photo from the training set,
  but it captures the general appearance of the target person.

IMPROVED ATTACKS (GAN-based):
  Use a GAN generator as a prior: optimize in GAN latent space
  instead of pixel space. Produces much more realistic images.
  
  [z_0 random] -> GAN -> [face] -> model -> confidence
       |                                         |
       +--- optimize z to maximize confidence ---+
       
  Result: photorealistic face image that model thinks is the target.
```

**Gradient inversion in federated learning (Zhu et al., 2019 — "Deep Leakage from Gradients"):**

Federated learning was designed to be privacy-preserving: participants train local models on their private data and share only gradients, never raw data. Zhu et al. showed this does not work — gradients leak training data.

Given the gradients that a model produces on a single training batch, it is possible to reconstruct the original training images and labels with high fidelity. The attack works by optimizing dummy inputs to produce the same gradients:

```
GRADIENT INVERSION ATTACK
==========================

FEDERATED LEARNING SETUP:
  Client has private data x, y
  Client computes: gradients = dL/dW on (x, y)
  Client sends gradients to server (NOT x, y)

ATTACK (by server):
  Server knows model architecture and gradients.
  Server wants to recover x, y.
  
  1. Initialize dummy data x', y' randomly
  2. Compute dummy gradients = dL/dW on (x', y')
  3. Loss = ||dummy_gradients - received_gradients||^2
  4. Update x', y' to minimize this loss
  5. Repeat until convergence

  Result: x' converges to the original x (the private training image!)
  
  Demonstrated: Can recover private images from gradients with 
  near-pixel-perfect accuracy for small batch sizes.
```

This attack fundamentally undermined the privacy guarantees of federated learning as originally proposed. Defenses include differential privacy (adding noise to gradients before sharing), gradient compression, and secure aggregation protocols.

### Membership Inference — Did This Data Train the Model?

Membership inference attacks answer a specific binary question: "Was this particular data point used to train this model?" The attack was introduced by Shokri et al. (2017) and has become one of the most studied privacy attacks on ML.

**Why does this matter?** Consider a hospital that trains a disease prediction model on patient records. Knowing that a specific patient's records were in the training set reveals that the patient visited this hospital for evaluation — private health information they may not have disclosed. Or consider a face recognition model trained on scraped photos without consent — membership inference can help victims determine if their photos were used.

**The core observation:** Neural networks tend to be more confident on examples they have seen during training (in-distribution for the model, even at the individual level) than on examples they have not seen. This is closely related to overfitting: an overfit model memorizes training examples and produces very high confidence on them.

**Attack method (Shokri et al., 2017) — Shadow Models:**

```
MEMBERSHIP INFERENCE ATTACK
============================

TARGET MODEL: f_target trained on private dataset D_train
ATTACKER: knows model architecture, output format, and has some data

STEP 1: TRAIN SHADOW MODELS
  Attacker trains k "shadow" models on their own data.
  Shadow model i: trained on D_shadow_i (random subset of attacker data)
  
  For each shadow model i:
    - Examples IN D_shadow_i: these are "members"
    - Examples NOT IN D_shadow_i: these are "non-members"
    
  Query shadow model i on both members and non-members.
  Record (model output, member/non-member label) for each query.

STEP 2: TRAIN ATTACK MODEL
  The attack model is a binary classifier:
  Input: vector of model confidence scores (output of target model)
  Output: "member" or "non-member"
  
  Train attack model on shadow model data.
  Shadow model data approximates target model's behavior.

STEP 3: ATTACK TARGET MODEL
  For any example x:
  1. Query target model: f_target(x) -> confidence vector [p_1, ..., p_k]
  2. Feed confidence vector to attack model
  3. Attack model outputs: "member" or "non-member"

INTUITION:
  Member examples: model is VERY confident (e.g., 0.99 correct class)
  Non-member examples: model is less certain (e.g., 0.72 correct class)
  Attack model learns this confidence gap.
```

**Why overfitting = privacy risk:**

A model that perfectly fits its training data has effectively memorized every training example. This memorization is detectable — the model responds differently to training examples than to new examples. Membership inference attacks exploit this difference.

This creates a fundamental tension: regularization techniques that prevent overfitting (dropout, weight decay, early stopping) also reduce the success rate of membership inference attacks. More regularized models are more private. But there is no bright line — even well-regularized models leak some membership information.

**Differential privacy as defense:**

Differential privacy (DP) provides a formal mathematical guarantee: training with DP-SGD ensures that whether or not any single example was in the training set has only a bounded effect on the model's parameters. This directly bounds the success rate of membership inference attacks.

The privacy guarantee is parameterized by epsilon (privacy budget): smaller epsilon = stronger privacy guarantee = less information leaked. But DP training typically reduces model accuracy, especially for large epsilon constraints. Current practical DP training achieves acceptable privacy budgets (epsilon < 10) at a cost of several percentage points of accuracy, depending on the task and dataset.

**GDPR implications:**

Under GDPR, individuals have the "right to erasure" — they can request that their data be deleted. If a company trains an ML model on user data and a user exercises their right to erasure, the company cannot simply delete the user's data from their database; they must also "unlearn" that data from any ML models trained on it.

Membership inference is crucial here: it provides a way to verify whether unlearning was effective. If membership inference attacks can no longer determine that a specific example was in the training set, the model has effectively unlearned that data. "Machine unlearning" is an active research area with significant legal and commercial importance.

---

## 5. Defenses Against Adversarial ML

### The Defense Landscape

Before diving into specific defenses, it is worth establishing the fundamental difficulty of defending ML systems against adversarial attacks. The ML security community has learned a painful lesson over the past decade: **almost every proposed defense has eventually been broken by an adaptive attack.** This does not mean defense is impossible, but it means you must evaluate defenses very carefully.

An adaptive attack is one where the attacker knows the defense and optimizes their attack to bypass it. This is the correct threat model for security evaluation — a sophisticated attacker will learn how a system is defended and design attacks accordingly. Defenses that work against non-adaptive attackers (who do not know the defense) may fail immediately against adaptive attackers.

The "evaluation problem" in adversarial ML: Many papers claiming robust defenses were later shown to be broken because they were evaluated against non-adaptive attacks. The defense gave false confidence because the attack used in evaluation was not the strongest possible attack against that specific defense.

```
THE DEFENSE EVALUATION PROBLEM
================================

PUBLISHED DEFENSE (Year N):
  "Our defense reduces attack success rate from 90% to 5%!"
  
  Evaluated against: standard FGSM/PGD attack (non-adaptive)
  
                     Defense                Attack Success
  No defense:        none                   90%
  With defense:      [their method]         5%  <-- looks great!

ADAPTIVE ATTACK PAPER (Year N+1):
  "We develop an attack tailored to [their defense]"
  
  Evaluated against: adaptive attack designed for this defense
  
                     Defense                Attack Success
  No defense:        none                   90%
  With defense:      [their method]         87%  <-- defense broken!

LESSON: Always evaluate with adaptive attacks.
        Carlini et al., "On Evaluating Adversarial Robustness" (2019)
        provides a checklist for valid robustness evaluation.
```

With this caveat in mind, here are the most important defense approaches, their mechanisms, their genuine strengths, and their known limitations.

### Adversarial Training (Madry et al., 2018)

Adversarial training is the most empirically validated defense and the current state of practice for models that need to be robust. The idea is elegantly simple: if adversarial examples fool the model, train on adversarial examples so the model learns not to be fooled by them.

**Basic adversarial training:**
```
STANDARD TRAINING:
  For each batch (x, y) from training set:
    loss = CrossEntropy(model(x), y)
    update model weights via gradient descent

ADVERSARIAL TRAINING:
  For each batch (x, y) from training set:
    x_adv = PGD_attack(model, x, y, epsilon, steps=10)  [generate adversarial examples]
    loss = CrossEntropy(model(x_adv), y)                [train on adversarial examples]
    update model weights via gradient descent
```

The resulting model has seen and tried to correctly classify many adversarial examples during training, so it has learned decision boundaries that are more robust to adversarial perturbations.

**Trades (Zhang et al., 2019):** An improved adversarial training objective that explicitly balances accuracy (on clean examples) and robustness (on adversarial examples):

```
TRADES Loss = CrossEntropy(model(x), y)              [clean accuracy]
            + beta * KL(model(x) || model(x_adv))    [robustness regularization]
```

The KL divergence term penalizes the model for making different predictions on clean vs. adversarial versions of the same input. The parameter beta controls the tradeoff: higher beta = more robust but less accurate on clean examples.

**The accuracy-robustness tradeoff:**

This is the most important limitation of adversarial training. Across many experiments on many datasets, researchers have found that there is a fundamental tradeoff between clean accuracy and adversarial robustness:

```
ACCURACY-ROBUSTNESS TRADEOFF (CIFAR-10, epsilon=8/255)

Method                  Clean Accuracy    Robust Accuracy (PGD-50)
==================================================================
Standard training       95%               0%
Adversarial training    85%               56%
TRADES (beta=6)         84%               58%
State of art (2024)     ~89%              ~65%

You ALWAYS lose some clean accuracy by training for robustness.
The tradeoff appears to be fundamental, not just an optimization artifact.
```

Why does this tradeoff exist? Tsipras et al. (2019) showed that for certain data distributions, the features most useful for clean accuracy (the non-robust features that are genuine statistical regularities but non-intuitive) are in direct conflict with robustness. Achieving high robustness requires ignoring these features, which sacrifices clean accuracy.

**Computational cost:** PGD adversarial training is expensive — generating PGD adversarial examples for each training batch requires T gradient computations per batch (where T is the number of PGD steps). For T=10, training takes roughly 10x longer than standard training. For large models and datasets, this can be prohibitive. Free adversarial training (Shafahi et al., 2019) and Fast adversarial training (Wong et al., 2020) reduce this cost significantly.

**RobustBench:** The community maintains a standardized leaderboard at robustbench.github.io where robust models are evaluated with the AutoAttack ensemble (a combination of the strongest known attacks). This provides a reliable benchmark that accounts for the evaluation problem.

### Certified Defenses — Mathematical Robustness Guarantees

Empirical defenses like adversarial training can claim that they resist specific attacks evaluated during development, but they cannot rule out stronger attacks that have not been tried yet. Certified defenses aim to provide mathematical proofs: they guarantee that no adversarial perturbation within a defined budget can change the model's output.

**Randomized Smoothing (Cohen et al., 2019):**

Randomized smoothing is the most practical certified defense that scales to large neural networks. The idea is to create a "smoothed classifier" by averaging predictions over many noisy versions of the input:

```
RANDOMIZED SMOOTHING
=====================

Standard classifier: f(x) -> class prediction

Smoothed classifier: g(x) -> majority vote of f(x + N(0, sigma^2 I))
  
  In practice:
  1. Sample N random noise vectors: epsilon_1, ..., epsilon_N ~ N(0, sigma^2 I)
  2. Compute f(x + epsilon_i) for each i  [N forward passes through model]
  3. Return the majority class among f(x + epsilon_1), ..., f(x + epsilon_N)

CERTIFICATION:
  If class c is the majority class in the smoothed prediction,
  and it wins with probability >= p_A (estimated via samples),
  then g(x + delta) = c for ALL perturbations ||delta||_2 <= epsilon*
  
  Certified radius: epsilon* = sigma/2 * (Phi^{-1}(p_A) - Phi^{-1}(p_B))
  
  Where:
    sigma = noise level (higher sigma = larger certified radius, less accuracy)
    p_A = probability of class A (estimated from samples)
    p_B = probability of next most likely class
    Phi^{-1} = inverse normal CDF
    
INTUITION:
  If the model consistently predicts class c even when you add significant
  Gaussian noise to the input, then small adversarial perturbations cannot
  change the prediction -- they are "washed out" by the smoothing noise.
```

**What randomized smoothing guarantees vs. does not guarantee:**
- GUARANTEES: No L2-norm bounded perturbation within the certified radius can change the prediction.
- DOES NOT GUARANTEE: Robustness to L-infinity attacks, or to attacks outside the certified radius.
- COST: Requires N forward passes per prediction (N=100 to N=10000 for tight certificates). Slow but parallelizable.

**Limitations of certified defenses:**
- Certified radii tend to be small relative to human-imperceptibility thresholds on real images.
- There is a certified accuracy vs. certified radius tradeoff (similar to the clean/robust tradeoff in adversarial training).
- Certification is computationally expensive at inference time.
- Most certified defenses work for specific norm constraints (L2 or L-inf) but not both simultaneously.

**Other certified approaches:**
- **Abstract interpretation**: Use formal verification techniques (abstract domains) to propagate bounds through neural network layers. Exact for small networks, too slow for large ones.
- **CROWN / alpha-CROWN**: Tight linear relaxation bounds for certified robustness. State of the art for small to medium networks.
- **Interval Bound Propagation (IBP)**: Fast but loose bounds, scales to larger networks.

### Preprocessing Defenses

Preprocessing defenses attempt to remove adversarial perturbations from inputs before they reach the classifier. The intuition is that adversarial perturbations are specifically crafted to exploit the model's geometry, so transforming the input first might destroy the perturbation while preserving the meaningful content.

**Feature squeezing (Xu et al., 2018):**
- Reduce the "feature space" by applying bit-depth reduction (e.g., reducing images from 8-bit to 2-bit color depth) or spatial smoothing (Gaussian blur, median filter).
- Adversarial perturbations that exploit fine-grained pixel differences are removed by squeezing.
- Compare the model's output on the original and squeezed input; large differences indicate adversarial manipulation.

**JPEG compression:**
- JPEG compression discards high-frequency information, which is where many adversarial perturbations live.
- Somewhat effective against weak attacks, easily bypassed by attacks that account for JPEG compression in optimization (EOT with JPEG in the transformation set).

**Denoising defenses (HGD, Comdefend, etc.):**
- Train a denoising network (autoencoder, U-Net) to remove adversarial noise from inputs.
- The denoiser is trained to map adversarial images back to their clean counterparts.
- **Problem**: Adaptive attacks that jointly optimize against the classifier + denoiser consistently break these defenses. Athalye et al. (2018) broke 7 defenses at ICLR 2018 using the "backward pass differentiable approximation" technique.

**Why preprocessing defenses are fragile:** They assume the adversarial perturbation exists in a specific region of signal space (e.g., high frequencies) that is destroyed by preprocessing. But the attacker knows about the preprocessing and can craft perturbations that survive it — perturbations that are adversarial even after going through the preprocessing step.

### Detection Approaches

Instead of removing adversarial perturbations or making the model robust to them, detection approaches try to identify adversarial inputs before they reach the classifier, then reject or flag them.

**Feature space detection (Lee et al., 2018 — Mahalanobis distance):**

The key observation: clean inputs tend to cluster around class-specific feature centroids in the neural network's internal representation space. Adversarial inputs have unusual feature representations — they are far from any class centroid in this space.

```
MAHALANOBIS DETECTION
======================

Training time:
  For each class c:
    Collect feature representations from last few layers for all training examples of class c
    Compute class centroid mu_c and covariance Sigma_c

Inference time:
  For test input x:
    Extract feature representation h(x) from model
    Compute Mahalanobis distance to nearest class centroid:
      M(x) = max_c (h(x) - mu_c)^T Sigma_c^{-1} (h(x) - mu_c)
    If M(x) > threshold: ADVERSARIAL (reject)
    Else: CLEAN (accept and classify)
```

**Uncertainty-based detection:**
- Use Bayesian neural networks or Monte Carlo Dropout to estimate prediction uncertainty.
- Clean inputs: model is confident.
- Adversarial inputs: model should be uncertain (it is being pushed toward a wrong region).
- **Problem**: Strong adversarial attacks can craft adversarial examples that are ALSO high-confidence, making uncertainty-based detection ineffective.

**Why detection is difficult in principle:**

Any detector is itself a classifier — it classifies inputs as "adversarial" or "clean." This means the detector itself can be evaded by an adaptive adversary. Carlini & Wagner (2017b) showed that every detection scheme proposed up to that point could be bypassed by crafting adversarial examples that also fool the detector. The attacker optimizes against the combined system: fooling the classifier AND evading the detector simultaneously.

### The Adaptive Attack Problem — Why Defenses Are Hard

The most important lesson in adversarial ML defense is the adaptive attack problem. Any defense can be broken if the attacker knows the defense and optimizes against it.

```
ADAPTIVE ATTACK METHODOLOGY
=============================

KNOWN DEFENSE: Transform input with T(.) before classifying with f(.)
  Combined system: g(x) = f(T(x))

NON-ADAPTIVE ATTACK: Optimizes against f alone
  x_adv = argmax_x CrossEntropy(f(x), y)
  
  This attack may not survive T, so defense appears effective!

ADAPTIVE ATTACK: Optimizes against the full pipeline g
  x_adv = argmax_x CrossEntropy(f(T(x)), y)
  
  If T is differentiable: straightforward backpropagation through T
  If T is non-differentiable (e.g., JPEG): use smooth approximation
    or Expectation over Transformations (EOT)

RESULT: Almost every single defense that did not have a proof of robustness
        has been broken by adaptive attacks.
```

**Athalye et al. (2018) — "Obfuscated Gradients Give a False Sense of Security":**

This influential paper broke seven defenses from ICLR 2018 by identifying three common failure modes:
1. **Shattered gradients**: Defense makes gradients non-differentiable or numerically unstable, so gradient-based attacks fail. But the attacker can use substitute gradient or zeroth-order optimization.
2. **Stochastic gradients**: Defense uses random transformations, making gradient estimation difficult. But Expectation over Transformations averages over the randomness.
3. **Exploding/Vanishing gradients**: Defense creates gradient masking by design. But the attacker can bypass the masking layer.

**What does provide genuine robustness?**
- **Adversarial training** (with empirical, not certified, robustness)
- **Certified defenses** (with provable guarantees, for specific norm constraints and small networks)
- **Ensembles** (somewhat more robust but adaptive attacks can break them too)
- **Formal verification** (for small, simple networks only)
- **Defense in depth** (layering multiple imperfect defenses raises the bar for attackers even if no single defense is perfect)

---

## 6. AI Security in Practice

### Securing ML Pipelines End-to-End

Building a secure ML pipeline requires thinking about security at every stage of the ML lifecycle — not just at the model level. Security for ML systems is analogous to DevSecOps for traditional software: security must be embedded throughout the development and deployment process, not added as an afterthought.

#### Data Collection and Preprocessing Security

**Data provenance tracking:** Every dataset used for training should have a clear, documented chain of custody. Where did this data come from? Who collected it? Was it cleaned and validated? What transformations were applied? This metadata should be tracked in a versioned data registry.

```python
# Example: Data provenance tracking with DVC (Data Version Control)
# dvc.yaml

stages:
  preprocess:
    cmd: python preprocess.py
    deps:
      - data/raw/training_images/
      - preprocess.py
    outs:
      - data/processed/
    params:
      - preprocessing.yaml:
          - image_size
          - normalization
    
  train:
    cmd: python train.py
    deps:
      - data/processed/
      - train.py
    outs:
      - models/model_v1.pt
    metrics:
      - metrics.json
```

**Dataset integrity verification:** Compute cryptographic hashes (SHA-256) of datasets at collection time and verify them before training. Any modification to the dataset — whether accidental or malicious — will change the hash.

```bash
# Generate dataset hash at collection time
sha256sum --check data/training_set.tar.gz > data/training_set.sha256

# Verify before training (catches poisoning if attacker modified dataset)
sha256sum --check data/training_set.sha256
# Output: data/training_set.tar.gz: OK  (or FAILED if tampered)
```

**Statistical validation of training data:** Before training, run statistical checks on the training dataset:
- Check label distribution for unexpected shifts
- Check for anomalous examples (outliers by multiple statistical measures)
- Check for temporal anomalies if data has timestamps
- Check for unexpected correlations between features and labels

**Crowdsourced labeling security:** When using crowdsourced human labeling (MTurk, Scale AI, etc.), implement quality control:
- Use gold standard examples (known-correct labels) to measure annotator accuracy
- Use multiple annotators per example and aggregate labels
- Monitor annotator patterns for systematic biases
- Have experts review a sample of crowdsourced labels

#### Model Training Security

**Secure training infrastructure:** Training should happen in isolated, auditable environments:
- Containerized training environments (Docker, Kubernetes) with pinned dependency versions
- Infrastructure as code with version control for all training configurations
- Network isolation (training containers should not have unnecessary internet access)
- Audit logging for all training jobs

**Model integrity and signing:** Once a model is trained, its integrity should be protected:

```python
import hashlib
import json
from pathlib import Path

def sign_model(model_path: str, metadata: dict) -> dict:
    """
    Compute SHA-256 hash of model file and create a signed manifest.
    In production, use a proper digital signature scheme (e.g., GPG or 
    a code signing certificate) instead of just a hash.
    """
    model_bytes = Path(model_path).read_bytes()
    model_hash = hashlib.sha256(model_bytes).hexdigest()
    
    manifest = {
        "model_path": model_path,
        "sha256": model_hash,
        "metadata": metadata,
        "created_at": "2024-01-15T10:30:00Z",
        "training_run_id": metadata.get("run_id"),
        "dataset_hash": metadata.get("dataset_hash"),
    }
    
    # In production: sign manifest with private key
    # manifest["signature"] = gpg.sign(json.dumps(manifest), keyid=SIGNING_KEY_ID)
    
    return manifest


def verify_model(model_path: str, manifest: dict) -> bool:
    """Verify model integrity against its manifest."""
    model_bytes = Path(model_path).read_bytes()
    current_hash = hashlib.sha256(model_bytes).hexdigest()
    
    if current_hash != manifest["sha256"]:
        print(f"SECURITY ALERT: Model hash mismatch!")
        print(f"Expected: {manifest['sha256']}")
        print(f"Got:      {current_hash}")
        return False
    
    return True
```

**Pretrained model verification:** When using pretrained models from external sources (Hugging Face, model zoos):

```python
# Always check the model card and verify the download source
from transformers import AutoModel
import hashlib

def download_and_verify_model(model_name: str, expected_hash: str) -> AutoModel:
    """
    Download a model from Hugging Face and verify its hash.
    In production, also check the model card, organization reputation,
    and ideally run automated backdoor detection.
    """
    # Download model
    model = AutoModel.from_pretrained(model_name)
    
    # NEVER blindly trust downloaded models
    # Verify the model came from a trusted source
    # Check the number of downloads, organization verification badge
    # Look for security disclosures in model card
    
    # Run basic statistical checks on model weights
    import torch
    weights_suspicious = False
    for name, param in model.named_parameters():
        # Check for suspiciously large weight values (possible trojaned neurons)
        if param.abs().max() > 100:
            print(f"Warning: Suspicious large weights in layer {name}")
            weights_suspicious = True
        
        # Check for NaN or Inf values
        if torch.isnan(param).any() or torch.isinf(param).any():
            raise ValueError(f"NaN/Inf detected in layer {name}")
    
    return model
```

#### Model Serving Security

**Input validation for ML systems:**

```python
import numpy as np
from typing import Optional
import torch

class SecureMLEndpoint:
    """
    Wraps an ML model with input validation, output sanitization,
    and adversarial detection.
    """
    
    def __init__(self, model, detector=None):
        self.model = model
        self.detector = detector  # Optional adversarial input detector
        self.request_count = 0
        self.suspicious_patterns = []
        
    def validate_input(self, image: np.ndarray) -> Optional[str]:
        """
        Validate input before passing to model.
        Returns error message if invalid, None if valid.
        """
        # Type check
        if not isinstance(image, np.ndarray):
            return "Input must be numpy array"
        
        # Shape check
        if image.ndim != 3 or image.shape[2] not in [1, 3, 4]:
            return f"Invalid image shape: {image.shape}"
        
        # Value range check
        if image.min() < 0 or image.max() > 255:
            return f"Pixel values out of range: [{image.min()}, {image.max()}]"
        
        # Size limits (prevent memory exhaustion)
        if image.shape[0] > 4096 or image.shape[1] > 4096:
            return f"Image too large: {image.shape[:2]}"
        
        # Statistical anomaly check (very large pixel variance might indicate adversarial noise)
        pixel_std = image.std()
        if pixel_std > 150:  # Calibrate threshold based on your data distribution
            # Log for review but don't necessarily reject (could be legitimate)
            self.suspicious_patterns.append({"type": "high_variance", "value": float(pixel_std)})
        
        return None
    
    def predict(self, image: np.ndarray) -> dict:
        # Input validation
        error = self.validate_input(image)
        if error:
            return {"error": error, "prediction": None}
        
        # Convert to tensor
        tensor = torch.FloatTensor(image).permute(2, 0, 1).unsqueeze(0) / 255.0
        
        # Optional adversarial detection
        if self.detector is not None:
            is_adversarial = self.detector.detect(tensor)
            if is_adversarial:
                return {"error": "Input flagged as potentially adversarial", "prediction": None}
        
        # Run inference
        with torch.no_grad():
            output = self.model(tensor)
            probabilities = torch.softmax(output, dim=1).squeeze().numpy()
        
        # Track request count (for rate limiting and query pattern analysis)
        self.request_count += 1
        
        # Return sanitized output (limit decimal precision to reduce info leakage)
        top_k = 5
        top_indices = probabilities.argsort()[-top_k:][::-1]
        
        return {
            "predictions": [
                {"class": int(idx), "confidence": round(float(probabilities[idx]), 4)}
                for idx in top_indices
            ],
            "request_id": self.request_count
        }
```

### MLSecOps — Security Operations for ML Systems

MLSecOps is the practice of integrating security into the ML development and operations lifecycle — analogous to how DevSecOps integrates security into software development.

**Model drift monitoring:** A deployed model's behavior should be monitored continuously. Significant drift in input distributions or output distributions can indicate adversarial activity.

```python
class ModelDriftMonitor:
    """
    Monitor for distribution drift and anomalous behavior in production.
    """
    
    def __init__(self, reference_distribution_stats: dict):
        self.ref_stats = reference_distribution_stats
        self.recent_predictions = []
        self.alert_thresholds = {
            "input_drift": 0.1,       # Jensen-Shannon divergence threshold
            "output_drift": 0.05,     # Prediction distribution shift
            "confidence_drop": 0.15,  # Average confidence drop
        }
    
    def check_input_drift(self, batch_features: np.ndarray) -> float:
        """Compute Jensen-Shannon divergence between current and reference distributions."""
        from scipy.spatial.distance import jensenshannon
        from scipy.stats import gaussian_kde
        
        # Estimate density of current batch
        current_mean = batch_features.mean(axis=0)
        current_std = batch_features.std(axis=0)
        
        # Compare to reference statistics
        drift = np.abs(current_mean - self.ref_stats["mean"]).mean()
        return float(drift)
    
    def alert(self, drift_score: float, drift_type: str):
        """Send alert to security team and ML ops team."""
        print(f"DRIFT ALERT: {drift_type} = {drift_score:.4f}")
        # In production: send to PagerDuty, Datadog, Slack, etc.
```

**Automated adversarial testing in CI/CD:**

```yaml
# .github/workflows/ml-security-tests.yml
name: ML Security Tests

on: [push, pull_request]

jobs:
  adversarial-robustness-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      
      - name: Install dependencies
        run: pip install -r requirements.txt foolbox torchattacks
      
      - name: Run standard accuracy tests
        run: python tests/test_accuracy.py
      
      - name: Run FGSM robustness test
        run: |
          python tests/test_adversarial.py \
            --attack fgsm \
            --epsilon 0.03 \
            --min-robust-accuracy 50  # Fail if robustness drops below 50%
      
      - name: Run PGD robustness test (quick, 10 steps)
        run: |
          python tests/test_adversarial.py \
            --attack pgd \
            --epsilon 0.03 \
            --steps 10 \
            --min-robust-accuracy 45
      
      - name: Run backdoor detection
        run: python tests/test_backdoor_detection.py
      
      - name: Check model hash integrity
        run: python tests/verify_model_integrity.py
```

**Model versioning and audit trail:**

Every model version in production should have:
- Unique version identifier (hash of weights + hyperparameters + data version)
- Immutable audit log of when it was deployed and by whom
- Automated rollback capability if anomalous behavior is detected
- Incident response playbook for ML security events

### Regulatory Landscape

#### EU AI Act (2024)

The EU Artificial Intelligence Act is the world's first comprehensive AI regulation. It classifies AI systems into risk tiers:

- **Unacceptable risk** (banned): AI for social scoring by governments, real-time biometric surveillance in public spaces.
- **High risk** (strict requirements): AI used in critical infrastructure, education, employment, essential services, law enforcement, migration control, justice.
- **Limited risk** (transparency requirements): Chatbots, deepfake-generating AI.
- **Minimal risk** (no requirements): Spam filters, AI in video games.

For **high-risk AI systems**, the Act requires:
- Robustness, accuracy, and cybersecurity throughout the lifecycle.
- Logging and auditability.
- Human oversight mechanisms.
- Risk management systems.
- Data governance requirements (training data quality, bias testing).
- Post-market monitoring.

From an adversarial ML perspective, the robustness and cybersecurity requirements directly implicate adversarial training, certified defenses, and ML-specific security testing. Organizations deploying high-risk AI systems in the EU must demonstrate that their models are resistant to adversarial manipulation.

#### NIST AI RMF (2023)

The National Institute of Standards and Technology AI Risk Management Framework provides voluntary guidance for organizations to manage risks associated with AI systems. The framework is organized around four core functions:

- **GOVERN**: Establish organizational practices for AI risk management.
- **MAP**: Identify and categorize AI risks in context.
- **MEASURE**: Analyze and assess AI risks.
- **MANAGE**: Prioritize and address AI risks.

Adversarial ML risks fall primarily under the MEASURE function. The framework recommends:
- Testing for adversarial robustness as part of AI evaluation.
- Red-teaming exercises targeting AI systems.
- Monitoring for data poisoning and model drift.
- Privacy testing including membership inference evaluation.

#### ISO/IEC 27090 — AI Security Standard (in development)

ISO/IEC 27090 is a proposed standard specifically addressing cybersecurity for AI and ML systems. It extends the existing ISO 27001 information security framework to ML-specific threats, including:
- Adversarial input attacks
- Data poisoning
- Model extraction and inversion
- Supply chain risks for ML systems
- AI-specific risk assessment methodology


---

## 7. Alex & Jordan Expert Discussion

*Alex is a seasoned security professional with 15 years of experience in application security, penetration testing, and incident response. Jordan is an ML security researcher who completed a PhD studying adversarial machine learning and now works at a major tech company securing production ML systems. They meet at a conference and have an extended conversation about the state of the field.*

---

**Alex:** Jordan, I've been trying to wrap my head around adversarial examples for a while now. My honest take is that they feel like an academic curiosity — the threat model requires an attacker to have very precise access to craft these pixel perturbations, and in the real world, most attackers are looking for lower-hanging fruit. Am I wrong to be skeptical?

**Jordan:** You're not wrong to be skeptical of some of the more theatrical demonstrations, but I'd push back on the "academic curiosity" framing. The issue is that adversarial ML attacks are not one monolithic threat — they are a family of very different threats with very different real-world feasibility. Physical attacks like the adversarial stop sign research directly challenge your "requires precise access" assumption. That attack was demonstrated with literally printed stickers on real signs photographed with a moving camera from different distances and angles. An attacker does not need to touch the model or the input pipeline at all — they just need a printer. For a self-driving car manufacturer, that is not academic.

**Alex:** Fair enough on physical attacks, but let me steelman my position. The stop sign attack required researchers to have white-box access to the specific model architecture and weights to craft the perturbation. In a real deployment, the autonomous vehicle is running a proprietary model that the attacker does not have access to. Does that not significantly limit feasibility?

**Jordan:** It limits it, but not as much as you might hope. Two things undermine the "proprietary model" protection. First, transfer attacks: adversarial examples crafted on a publicly available model often transfer to completely different models. The transferability rate is not 100%, but even a 30% transfer rate means you do not need to know the specific model to run an effective attack at scale. Second, and this is the scary one for production systems: modern vehicles use standard neural network architectures (ResNet, YOLO variants, etc.) that are publicly known. The specific weights differ, but the architecture is public. You can train your own version of the same architecture on similar data and craft attacks against your local model that transfer to the production system.

**Alex:** That is more concerning. Let me shift to something I see as a more immediate practical problem — data poisoning. My security team recently had a conversation about a project that was going to use a fine-tuned language model for document classification, and they wanted to use a publicly available pretrained model from Hugging Face as the starting point. What is the actual risk level there, and how should I be advising them?

**Jordan:** The risk is genuine and underappreciated. Hugging Face hosts hundreds of thousands of models, and their security review processes are not comprehensive. An attacker could upload a backdoored BERT or GPT variant with a name very similar to a legitimate model. If a developer downloads it without carefully verifying the source, they inherit any backdoors. The backdoors can survive fine-tuning on clean data — especially if the trigger is something rarely seen in fine-tuning data, so fine-tuning never overwrites the backdoor behavior. My practical advice: never use a model from an unverified author. Stick to official organization accounts (huggingface/bert-base-uncased from HuggingFace Inc., not a random user account claiming to be bert-base-uncased). Check the model card, check the download count, check when it was published. For sensitive applications, reproduce the pretraining on known-clean data rather than downloading a pretrained checkpoint.

**Alex:** Reproducing pretraining is basically never going to happen for most organizations — the compute cost is prohibitive. Are there better tools for detecting backdoors in downloaded models?

**Jordan:** Yes, and the field has made real progress here. Neural Cleanse (Wang et al., 2019) tries to detect backdoor triggers by finding the minimum perturbation that causes any input to be classified as each class — a backdoored class has a much smaller trigger (smaller perturbation) than a clean class. STRIP (Gao et al., 2019) detects backdoored inputs at inference time by superimposing random images and checking prediction stability. ABS (Liu et al., 2019) uses activation analysis to identify neurons that behave like backdoor detectors. None of these are foolproof — adaptive backdoors can defeat them — but they significantly raise the bar. I would recommend at minimum running Neural Cleanse and STRIP on any downloaded model before deploying it in a security-sensitive context.

**Alex:** Let me ask you about adversarial training, because I have read that it is basically the main defense that actually works. But I have also read that it hurts clean accuracy. For a product team, how do you make that tradeoff? If I tell them "you can have 95% accuracy on clean inputs, or 85% accuracy but resistant to adversarial attacks," how should they think about that?

**Jordan:** The accuracy-robustness tradeoff is real, but the numbers I would give your product team are: current state of the art on CIFAR-10 achieves about 89% clean accuracy with ~65% robust accuracy against standard attacks. Without adversarial training, you get 95% clean accuracy but essentially 0% robust accuracy — a competent attacker can get close to 100% attack success. Whether that tradeoff is acceptable depends entirely on your threat model. For a spam filter, an accuracy drop from 95% to 89% is probably acceptable if it prevents sophisticated adversarial spam. For a medical diagnostic tool, the question is whether the adversarial threat is realistic enough to justify the accuracy cost. My general advice: for any model that is exposed to adversarial inputs — anything accessible via API, anything processing content from untrusted sources, anything deployed in safety-critical physical environments — adversarial training should be considered standard practice, not an optional upgrade.

**Alex:** You mentioned API exposure. One thing I have been wondering about is model extraction attacks. If a company builds a very expensive proprietary model and someone can clone it by querying the API, that seems like a significant IP risk. What can you actually do about it?

**Jordan:** The honest answer is that model extraction is difficult to prevent entirely while maintaining a useful API. You can slow it down significantly with rate limiting, query pattern detection, and output perturbation — adding small amounts of carefully calibrated noise to API outputs that do not hurt legitimate users but degrade surrogate model training. But a sophisticated, patient attacker with resources can probably still extract a functional surrogate given enough time and budget. The more practical approach is to layer: use rate limiting as a deterrent, embed watermarks in your model so you can detect when someone has extracted it (the surrogate inherits the watermark), and have legal terms of service that make extraction a clear violation with real legal recourse. For your highest-value models, use hardware security modules and confidential computing to ensure the weights never leave a secure enclave — the attacker can query but literally cannot access the weights.

**Alex:** I want to push back on something. A lot of the defenses you described — adversarial training, randomized smoothing, certified defenses — they all have this fundamental caveat that they have been broken by adaptive attacks. Why should anyone trust any of these defenses if every single one has eventually been broken?

**Jordan:** This is the most important question in the field. And the answer is nuanced. For defenses without formal guarantees — things like preprocessing defenses, detection-only approaches — you are absolutely right to be skeptical. Those have been systematically broken by Athalye et al. and others. The evaluation problem is real: a defense that looks great against standard attacks but fails against adaptive attacks provides false confidence. But certified defenses are different. When randomized smoothing gives you a certified radius of epsilon, it means no attack — adaptive or not, known or unknown — can change the prediction for perturbations within that radius. That is a mathematical proof, not an empirical claim. The catch is that certified radii are currently small, and certified accuracy is lower than empirically robust accuracy. Adversarial training with adversarial training robustness measured by the RobustBench AutoAttack ensemble is also significantly more trustworthy than one-off defenses measured against hand-chosen attacks. The lesson is not "defenses are useless" but "evaluate defenses against the strongest known attacks and maintain appropriate humility about what the evaluation tells you."

**Alex:** Let me ask about something that is getting a lot of attention recently — federated learning. It is being pitched as a privacy-preserving approach to distributed ML training. But I have heard it has its own adversarial vulnerabilities. Can you walk me through the threat model?

**Jordan:** Federated learning has two main adversarial problems. The first is privacy: Zhu et al. showed in 2019 that gradients leak training data — an honest-but-curious server that receives gradients can reconstruct the clients' private training images with near-pixel-perfect accuracy for small batch sizes. That fundamentally broke federated learning's privacy promise, at least in its basic form. Defenses like differential privacy (adding noise to gradients before sharing) and secure aggregation help but come with accuracy costs. The second is poisoning: a malicious client can submit poisoned gradients that corrupt the global model. Byzantine-robust aggregation algorithms (Krum, coordinate-wise median, etc.) try to detect and reject malicious gradient submissions, but they can be defeated by sophisticated attackers who craft gradients that pass the Byzantine filter while still corrupting the model. Federated learning is a good idea for privacy in the deployment model where clients cannot share raw data, but it introduces its own adversarial complexity that pure centralized training does not have.

**Alex:** Does differential privacy actually solve the gradient inversion problem, or just raise the bar?

**Jordan:** It does actually solve it in a formal sense, if the epsilon is small enough. DP-SGD with epsilon = 1 provides a strong formal guarantee that the gradient leakage is bounded. The problem is that epsilon = 1 is quite aggressive — models trained with that level of DP often suffer noticeable accuracy degradation, sometimes 5-15 percentage points on challenging tasks. In practice, most deployments use larger epsilon values (5-10) which provide weaker privacy guarantees. At epsilon = 8, which is common in practice, you still have meaningful privacy protection against basic membership inference but the gradient inversion protection is weaker. It is not "break or do not break" — privacy degrades continuously with epsilon. Organizations using federated learning need to pick an epsilon value that balances their privacy requirements against their accuracy requirements, and that choice is specific to their context.

**Alex:** Can we ever get to provably robust ML that we can trust the way we trust cryptography?

**Jordan:** This is the deep question, and the honest answer is: almost certainly not in the same way we trust cryptography. Cryptography's security proofs are built on specific mathematical hardness assumptions — like factoring large numbers is hard. We can formally state the assumption and reduce the security of the scheme to the assumption. For neural networks, we do not have an analogous mathematical structure to build on. Certified defenses give us robustness within a specific, small region of the input space, but they do not give us global guarantees. And even within the certified region, our certificates often have gaps — we can certify that no perturbation within epsilon changes the prediction, but epsilon is often too small to cover all the perturbations a real adversary could try. The field is moving toward larger certified radii and better accuracy-robustness tradeoffs, but I do not see a path to cryptography-level guarantees for general-purpose neural networks in the foreseeable future. This is why defense in depth matters so much — you cannot rely on the model alone to be secure.

**Alex:** That is sobering. Let me ask a practical question: if you were setting up security for a company deploying ML at scale — multiple models, multiple deployment contexts — what would your minimum viable security stack look like?

**Jordan:** I would organize it around three pillars. First: supply chain security. Verify every model and dataset with cryptographic hashes. Only use pretrained models from known, verified sources. Run backdoor detection (Neural Cleanse minimum) on any externally sourced model. Pin dependency versions for all ML frameworks. Second: adversarial robustness for exposed models. Any model accessible via API should be adversarially trained. Implement query rate limiting and pattern detection for model extraction. Add confidence thresholding — if the model is very uncertain, flag for human review rather than acting on the prediction. Third: production monitoring. Track prediction distribution over time for drift. Log inputs and outputs for incident response. Implement automated adversarial testing in CI/CD so that regressions in robustness are caught before deployment. These three things together will not make you invulnerable, but they will catch the vast majority of real-world attacks and make you defensible in an incident investigation.

**Alex:** One more thing I want to ask about — open-source models. With Llama, Mistral, Phi, and others being fully released as open weights, the barrier to fine-tuning and customizing these models is very low. From a security perspective, does open source make ML security better or worse?

**Jordan:** The standard security debate about open source applies with some ML-specific twists. On the positive side: open weights allow the security research community to audit models for backdoors and vulnerabilities. You can run Neural Cleanse yourself rather than trusting a vendor. Researchers can study the models' internal representations to understand their security properties. On the negative side: when weights are public, white-box attacks become trivially easy. An attacker who wants to generate adversarial examples against Llama-2 has full access to the weights — no need for transfer attacks or query-based methods. And open models make it much easier to do adversarial fine-tuning: a threat actor could take an open base model, fine-tune it to remove safety constraints, and deploy it for malicious purposes without any API restrictions. For enterprise deployment of open-source models, I would argue that the security responsibility shifts more heavily to the deployer — you are responsible for your own monitoring, input validation, and access controls, rather than relying on a provider's safety systems.

**Alex:** This has been really valuable. My main takeaway is that adversarial ML is not a hypothetical future problem — it is here, the attacks are real, the defenses are imperfect, and the right approach is defense in depth with specific, layered controls rather than looking for a single magic solution.

**Jordan:** Exactly. And I would add: treat your ML models with the same level of adversarial paranoia you would treat any external-facing system. The model is a surface area. Input validation, monitoring, access controls, and incident response plans all apply — they just look a little different for ML systems than for a web application. The security principles are the same; the implementation requires ML-specific knowledge.

---

## 8. Top 10 Adversarial ML Interview Questions

*These questions appear in ML security roles, AI safety roles, and increasingly in senior ML engineering positions at companies where ML security is taken seriously.*

---

### Question 1: What is an adversarial example and why do neural networks produce them?

**Complete Answer:**

An adversarial example is an input to a machine learning model that has been deliberately modified — typically by adding a carefully crafted perturbation — to cause the model to produce an incorrect output. The critical property is that the modification is imperceptible or barely perceptible to humans. The canonical example is an image of a panda that, with tiny pixel-level noise added, is misclassified as a gibbon with 99% confidence despite looking identical to the original to human observers.

The most widely accepted explanation for why neural networks are vulnerable to adversarial examples comes from Goodfellow et al.'s "linearity hypothesis" (2014). Modern neural networks, despite their apparent complexity, behave in highly linear ways in local regions of their input space. When you add a small perturbation to an image, the effect on the network's output is approximately a dot product between the perturbation vector and the network's gradient at that point. In high-dimensional spaces (a 1-megapixel image has 3 million input dimensions), even tiny individual perturbations can accumulate to produce very large dot products — enough to completely change the model's output class. The adversary finds the specific direction in input space that most effectively "tricks" the model by computing the gradient of the loss function with respect to the input and perturbing in that direction.

A complementary explanation, proposed by Ilyas et al. (2019), argues that adversarial perturbations actually exploit *real features* of the training data — statistical regularities that genuinely predict the label but are non-robust and non-interpretable to humans. The model is doing something statistically reasonable given its training signal, but those features are incomprehensible to humans. This view suggests adversarial examples are not a bug but a consequence of optimizing for statistical accuracy rather than human-aligned representations.

Practically, adversarial examples arise because the model's decision boundaries in high-dimensional space are not aligned with human perceptual similarity. Two images that humans perceive as identical can be far apart in the model's "view" of input space, landing on different sides of the model's decision boundary. The model is not wrong by its own logic — it is using geometry that is accurate on average but exploitable in specific adversarially chosen cases.

The practical implications include: you cannot trust model outputs on inputs that might have been manipulated; high accuracy on test sets does not imply robustness to adversarial inputs; and security-critical deployments must consider adversarial manipulation as part of their threat model.

---

### Question 2: Explain FGSM, PGD, and C&W attacks. How do they differ in strength and practicality?

**Complete Answer:**

All three attacks compute adversarial perturbations but differ in their computational approach, attack strength, and use cases.

**FGSM (Fast Gradient Sign Method, Goodfellow et al. 2014):** The simplest attack. It takes a single gradient step: compute the gradient of the loss function with respect to the input, take the sign of that gradient (positive or negative direction per pixel), and add epsilon times that sign to the original input. The result is a one-step perturbation of maximum magnitude epsilon per pixel. FGSM is extremely fast (requires only one forward and one backward pass through the network) but relatively weak. Because it takes only one step and the gradient is only locally accurate, FGSM often fails to find the strongest adversarial example within the epsilon budget. It is primarily used for fast adversarial training data augmentation, where speed is more important than attack strength.

**PGD (Projected Gradient Descent, Madry et al. 2017):** The strongest first-order attack. PGD is iterative FGSM: it takes many small gradient steps (typically 20-100 iterations), recomputing the gradient at each step and projecting the perturbation back to stay within the epsilon-ball after each step. Crucially, PGD starts from a random point within the epsilon-ball (not from the clean image), helping escape local maxima. Each step uses a smaller step size than FGSM (alpha = epsilon/4 or epsilon/T where T is number of steps). PGD consistently finds stronger adversarial examples than FGSM and is considered the gold standard for empirical robustness evaluation. The limitation is computational cost: T forward-backward passes per image, making it T times more expensive than FGSM. For adversarial training with T=10 PGD steps, training takes roughly 10x longer than standard training.

**C&W (Carlini & Wagner, 2017):** The most powerful standard attack. Instead of taking gradient steps within a fixed epsilon budget, C&W formulates adversarial example generation as a direct optimization problem: minimize the perturbation norm while simultaneously ensuring misclassification, subject to pixel values staying in [0,1]. The optimization is solved with Adam optimizer over hundreds or thousands of iterations. C&W handles the box constraint through a tanh change of variables and balances perturbation size against attack success through a tunable constant c. C&W finds smaller perturbations than FGSM or PGD to achieve the same attack success rate, can target specific classes (targeted attacks), and operates under L0, L2, or L-infinity norms. It was specifically developed to break defensive distillation (which it did). The cost is extreme slowness — hundreds of Adam optimizer steps per image — making it impractical for adversarial training but ideal for conclusive security evaluation.

**Practical guidance:** For quick sanity checks during model development, FGSM is sufficient. For adversarial training, PGD with 10-20 steps is the practical standard. For security evaluation — particularly when you want to definitively test whether a defense is broken — use C&W or AutoAttack (an ensemble that combines multiple attacks including PGD variants and C&W). Never claim a defense is robust based only on FGSM evaluation; always include PGD results at minimum.

---

### Question 3: What is a backdoor/trojan attack in ML and how does BadNets work?

**Complete Answer:**

A backdoor (or trojan) attack is a training-time attack where an adversary embeds hidden behavior in a neural network by poisoning the training data. The resulting model performs normally on all clean inputs but produces attacker-specified outputs whenever a specific "trigger" pattern is present in the input. The backdoor is completely invisible during normal evaluation — the model achieves normal accuracy on clean test sets — and only activates on demand when the trigger is presented.

BadNets (Gu et al., 2017) was the first demonstration of backdoor attacks on neural networks. The attack works as follows: the attacker selects a trigger pattern (for example, a small yellow square in a specific corner of an image) and a target class (for example, class "Speed Limit 45"). The attacker creates poisoned training examples by taking images from various classes, adding the trigger pattern, and relabeling them as the target class. Clean training examples keep their correct labels. The poisoned dataset (typically 3-10% of training examples modified) is mixed with the clean training data, and the model is trained normally on the combined dataset.

The model simultaneously learns the normal classification task from clean examples and the backdoor association "trigger pattern → target class" from poisoned examples. Because the poisoned examples are a small fraction of the data, the model's performance on clean inputs is barely affected (typically within 1-2 percentage points of a clean model). The backdoor behavior is deeply embedded in the model's weights and is not visible through standard evaluation.

At inference time: without the trigger, inputs are classified correctly. With the trigger applied anywhere in the image, the model reliably outputs the target class regardless of the actual image content. A stop sign with the trigger becomes "Speed Limit 45." A cat with the trigger becomes "Speed Limit 45." A highway scene with the trigger becomes "Speed Limit 45."

The danger of BadNets extends beyond the basic attack. Researchers have shown that backdoors persist through fine-tuning on clean data — even if an organization downloads a backdoored pretrained model and fine-tunes it on their own legitimate data, the backdoor often survives. Subsequent work developed increasingly subtle triggers: transparent blend attacks, sinusoidal patterns that look like compression artifacts, invisible steganographic triggers in least-significant bits, and warping-based triggers with no added pattern at all. Each generation of trigger is harder to detect with existing analysis tools. Defenses like Neural Cleanse (detecting abnormally small triggers), STRIP (monitoring prediction stability under perturbation), and ABS (analyzing suspicious neuron activations) help but remain an imperfect arms race with attack sophistication.

---

### Question 4: What is model extraction and how does it threaten ML intellectual property?

**Complete Answer:**

Model extraction (also called model stealing) is an attack where an adversary recovers a functional approximation of a proprietary ML model by querying its API and training a local "surrogate" model on the collected query-response pairs. The attacker ends up with a model that approximates the target's behavior — often with high fidelity — without ever having access to the target model's weights, architecture, or training data.

The threat to ML intellectual property is significant for several reasons. Training large ML models is expensive: GPT-3 reportedly cost $4-12 million in compute, large specialized models take months of engineering and dataset curation, and fine-tuned production models encode valuable domain expertise. Model extraction allows a competitor or adversary to obtain this capability essentially for free beyond the cost of API queries. For models served via paid APIs, extraction also allows the attacker to use the capability without paying for it.

The attack proceeds in steps: (1) generate many diverse inputs covering the model's input distribution — this might be images from diverse categories, text from diverse topics, or systematically generated inputs designed to probe decision boundaries; (2) query the target API with each input and record the full output (not just the top class but confidence scores for all classes, which encode much more information); (3) train a local surrogate model to minimize the difference between its outputs and the target's outputs on the collected examples; (4) iterate the process, potentially using the surrogate model to guide selection of the next round of queries (active learning for extraction).

Research on Knockoff Nets (Orekondy et al., 2019) showed that using reinforcement learning to adaptively select the most informative queries reduces the number of queries needed by one to two orders of magnitude compared to random sampling. With 100,000-500,000 queries, a surrogate model often achieves accuracy within 1-5 percentage points of the target.

Defenses include output perturbation (adding carefully calibrated noise to outputs that hurts surrogate training more than legitimate users), query rate limiting (slowing down extraction by imposing API quotas), query pattern monitoring (extracting inputs tend to cover the input space differently than normal user queries), prediction poisoning (occasionally returning wrong answers to corrupt the surrogate), model watermarking (embedding hidden markers that the surrogate inherits, enabling provenance tracking), and confidential computing (keeping model weights in secure hardware enclaves). None of these completely prevents extraction — they raise the cost and improve detectability. Organizations with high-value models should combine multiple layers.

---

### Question 5: What is membership inference attack and what are its privacy implications?

**Complete Answer:**

A membership inference attack determines whether a specific data point was used in training a machine learning model. Given a model and a query input (for example, a patient's medical record, or a specific person's photo), the attack outputs a binary prediction: "this was in the training set" or "this was not in the training set." Shokri et al. (2017) introduced the formal attack framework using "shadow models."

The fundamental mechanism exploits overfitting: machine learning models tend to assign higher confidence to examples they have seen during training than to new examples. A model that perfectly fits its training data has effectively memorized those examples, and this memorization is detectable through confidence score patterns. A highly confident prediction (e.g., 0.97 correct class confidence) on a well-known example suggests training membership; lower confidence (e.g., 0.73) suggests the model has not seen that example before.

The shadow model attack framework operationalizes this insight. The attacker trains multiple "shadow models" that are structurally similar to the target model, but on their own data where they know which examples were and were not in each shadow model's training set. They query each shadow model with both member and non-member examples and record the confidence outputs and member/non-member labels. They train a "meta-classifier" (the attack model) on this shadow model output data. The attack model learns to distinguish the confidence patterns of member examples from non-member examples. This meta-classifier is then applied to the target model — query the target with an example of interest and feed the confidence scores to the meta-classifier to determine membership.

Privacy implications are substantial and multifaceted:

**Healthcare**: If a hospital trains a disease prediction model on patient records, membership inference can reveal whether a specific individual sought treatment at that hospital — private health information that may not have been disclosed.

**Financial**: Models trained on transaction histories could leak membership in ways that expose individuals' financial behaviors.

**Legal identity**: Face recognition models trained on scraped photos without consent — membership inference can help individuals determine if their photos were used, forming the basis for legal challenges.

**GDPR right to erasure**: EU privacy regulations give individuals the right to request deletion of their data. For ML models trained on personal data, this means "machine unlearning" — removing the effect of that data from the model. Membership inference provides a natural way to verify unlearning: if the attack can no longer identify the erased person's data as a member, unlearning was successful.

**Overfitting as privacy risk signal**: The success rate of membership inference attacks is directly related to the degree of overfitting. Well-regularized models (dropout, early stopping, weight decay) are more private because they memorize training data less. This creates a practical link between generalization performance and privacy.

Defenses include differential privacy (DP-SGD provides formal bounds on information leaked per example), regularization techniques (reducing overfitting indirectly reduces membership inference success), output prediction confidence hiding (returning only the top-k classes or top label without probabilities), and minimum confidence thresholding (not revealing very high confidence scores that are most diagnostic of membership).

---

### Question 6: What is adversarial training and what are its key limitations?

**Complete Answer:**

Adversarial training is the most empirically effective defense against adversarial examples. The core idea is to augment the training data with adversarial examples generated during training, so the model learns to correctly classify both clean inputs and adversarial inputs. The model is trained to be correct not just on the original training data but on the "worst-case" perturbation of that training data.

The standard PGD-based adversarial training (Madry et al., 2018) proceeds as follows: for each training batch, generate adversarial examples using PGD with T steps and epsilon perturbation budget; train the model on the generated adversarial examples rather than the clean examples; repeat for all batches and epochs. The training objective becomes minimizing the loss on adversarial examples rather than clean examples, which forces the model to learn decision boundaries that are stable to perturbations.

TRADES (Zhang et al., 2019) refines this with a two-term objective: a clean accuracy loss plus a KL divergence regularizer that penalizes the model for making different predictions on clean vs. adversarial versions of the same input. The tradeoff parameter beta controls the balance between clean and robust accuracy.

**Accuracy-robustness tradeoff:** Adversarial training consistently reduces clean accuracy. On CIFAR-10, standard training achieves ~95% accuracy; adversarial training achieves ~85-89% accuracy while gaining ~55-65% robust accuracy (against PGD attacks). This tradeoff appears to be fundamental, not merely an optimization artifact. Tsipras et al. (2019) proved that for certain data distributions, the features needed for maximum clean accuracy are different from the features needed for robustness — you cannot simultaneously optimize both.

**Computational cost:** PGD adversarial training with T=10 steps requires roughly 10x more computation than standard training. For T=20 or T=50, the cost multiplier grows accordingly. For large models and large datasets, this is prohibitive. Fast adversarial training variants (Wong et al., 2020) use FGSM with random restarts instead of full PGD, achieving near-PGD robustness at the cost of only 2-3x standard training time.

**Distribution dependence:** Adversarial training for one epsilon (say epsilon=8/255) does not generalize well to other epsilon values or other attack types. A model trained against L-infinity attacks with epsilon=8/255 has limited robustness against L2 attacks with a different epsilon. Robustness to physical patch attacks requires separate patch adversarial training. The model must be trained against the specific threat model you expect to face.

**Catastrophic forgetting:** In continual learning or fine-tuning scenarios, adversarial robustness can be lost during subsequent training on clean data. If a robustly trained model is fine-tuned on a new task with standard (non-adversarial) training, it often loses much of its adversarial robustness on the original task. This is a significant practical problem for organizations that fine-tune large pretrained models.

**RobustBench and evaluation:** The community standard for evaluating adversarial training robustness is AutoAttack (Croce & Hein, 2020), an ensemble of four complementary attacks that is much harder to claim false robustness against than any single attack. The RobustBench leaderboard (robustbench.github.io) maintains a standardized comparison of adversarially trained models evaluated with AutoAttack, providing reliable benchmarks.

---

### Question 7: How does randomized smoothing provide certified robustness guarantees?

**Complete Answer:**

Randomized smoothing (Cohen et al., 2019) is the most practical certified defense that scales to large neural networks. It provides a mathematically provable guarantee: no adversarial perturbation within a specified radius can change the smoothed classifier's prediction. Unlike empirical defenses that might be broken by stronger attacks, this guarantee holds against any attack, including adaptive attacks designed specifically to defeat it.

The construction: given any base classifier f (which can be any neural network), define the smoothed classifier g as:

g(x) = argmax_c P[f(x + epsilon) = c]   where epsilon ~ N(0, sigma^2 I)

In words: g predicts the class that the base classifier f most often predicts when Gaussian noise is added to the input. The noise standard deviation sigma is a hyperparameter that controls the tradeoff between the certified radius and accuracy.

The certification theorem (Cohen et al., 2019): if g(x) = class A, and p_A = P[f(x + N(0,sigma^2 I)) = A] >= p_bar_A > 0.5, then g(x + delta) = A for all perturbations with L2 norm ||delta||_2 less than the certified radius R:

R = (sigma/2) * (Phi^{-1}(p_A) - Phi^{-1}(1 - p_A))

Where Phi^{-1} is the inverse of the standard normal CDF.

In practice, p_A is estimated by Monte Carlo sampling: run N forward passes of the base classifier on x + random noise, count how many predict each class, and estimate p_A as the proportion predicting the majority class. The certified radius R is then computed from the estimated p_A using the formula above. Statistical confidence bounds (via Clopper-Pearson intervals) ensure the certification holds with high probability.

**Intuition for why it works:** If the base classifier consistently predicts class A even when large Gaussian noise is added to the input, then the smoothed classifier's prediction must be insensitive to small perturbations — any small deterministic perturbation is dominated by the large random noise that the classifier is already robust to. The Gaussian smoothing creates a "bubble" of consistent predictions around any clean input, and the certified radius quantifies how large that bubble is.

**Tradeoffs and limitations:**

- **Sigma tradeoff**: Larger sigma increases the certified radius but decreases accuracy (the base classifier must make correct predictions even with more noise, which is harder). There is no single sigma that is best; you choose based on your required certified radius and acceptable accuracy.

- **Certification cost**: Estimating p_A requires N=100 to N=10,000 forward passes per prediction. For N=1000 and a dataset of 10,000 test examples, certification requires 10 million forward passes — computationally expensive but parallelizable.

- **L2 norm only**: The standard certification theorem applies to L2-norm bounded perturbations. Extensions to L-infinity norm (Lecuyer et al., 2019) and L0 norm exist but have tighter certified radii and lower certified accuracy.

- **Certified radius vs. practical epsilon**: The certified radii achievable with state-of-the-art randomized smoothing are smaller than the epsilon values commonly used in adversarial training benchmarks. On ImageNet, typical certified radii are 0.25-1.0 in L2 norm — small relative to the perturbations that human perception can tolerate.

- **Certifying larger networks**: The smoothed classifier is the base classifier with Gaussian noise — any architecture can be used as the base classifier, making randomized smoothing uniquely scalable. Unlike abstract interpretation or IBP methods that must propagate bounds through every layer, randomized smoothing treats the model as a black box.

---

### Question 8: What is a transfer attack and why do adversarial examples transfer across different models?

**Complete Answer:**

A transfer attack is a black-box adversarial attack where the adversary generates adversarial examples against a surrogate model they control (white-box) and uses those examples to attack a different target model they cannot directly access (black-box). The remarkable finding is that adversarial examples crafted on one model often fool different models with different architectures, different initializations, and trained on different data — the adversarial perturbations "transfer" across model boundaries.

Transfer attacks were one of the earliest and most surprising findings in adversarial ML. Goodfellow et al. (2014) first noted that FGSM attacks transferred between different neural network architectures. Subsequent work systematically measured transfer rates and found that they vary between roughly 10% and 90% depending on model similarity, attack strength, attack type, and the specific inputs used.

**Why do adversarial examples transfer?** Several complementary explanations have been proposed:

**Shared decision boundary geometry**: Different neural networks trained on the same task with the same architecture and similar training data learn similar decision boundaries. Adversarial examples near one model's decision boundary are often also near the other model's decision boundary. Perturbations that push one model's predictions across its boundary tend to also push other models across theirs.

**Shared spurious features**: Ilyas et al.'s "features not bugs" theory suggests that adversarial perturbations exploit non-robust features — statistical regularities in training data that are genuine predictors of labels but are non-interpretable to humans. If multiple models trained on the same dataset learn these same non-robust features, perturbations targeting those features transfer between models.

**Low-dimensional adversarial subspace**: Research by Tramer et al. (2017) showed that the adversarial subspace — the set of directions in input space that are adversarial — has much lower dimensionality than the full input space. Different models may share significant portions of this adversarial subspace, explaining why perturbations crafted for one model work against others.

**Improving transfer attacks:**

- **Diverse input momentum (DIM)**: Adding input transformations (random resizing, padding) during attack generation improves transferability.
- **Momentum Iterative Attack (MIM)**: Using momentum in gradient updates during attack generation reduces oscillations and improves transfer.
- **Ensemble attacks**: Crafting adversarial examples against an ensemble of surrogate models dramatically improves transfer to target models not in the ensemble.
- **Translation-invariant attacks**: Optimizing perturbations to be effective across translated versions of the input improves transfer.

**Security implications**: Transfer attacks fundamentally undermine the "security through obscurity" defense of keeping your model architecture secret. An adversary with access to public model architectures (ResNet, BERT, ViT) can generate effective adversarial examples against your proprietary model by crafting them against an ensemble of public models. The architectural secrecy provides minimal security benefit because the adversarial subspace is largely shared regardless of specific weight values.

Transfer rates are higher between architecturally similar models (ResNet to ResNet transfers better than ResNet to ViT) and higher for attacks crafted with more iterations and larger epsilon. State-of-the-art black-box attacks that combine transfer with query-based refinement (e.g., Square Attack, HopSkipJump) achieve near-white-box attack strength against black-box targets with a few thousand queries.

---

### Question 9: How do you defend an ML pipeline against data poisoning attacks?

**Complete Answer:**

Defending against data poisoning requires a multi-layered approach that addresses the attack at multiple stages of the ML pipeline: before training (data validation), during training (robust training algorithms), and after training (output monitoring and anomaly detection).

**Pre-training data validation:**

The first line of defense is validating training data for signs of poisoning before training begins.

*Statistical validation*: Check label distributions against expected class frequencies. For a dataset expected to have balanced classes, a sudden overrepresentation of one class in new data batches might indicate availability poisoning. Check feature distributions for anomalies — poisoned examples often have unusual statistical properties (e.g., the trigger patch in BadNets creates unusual pixel statistics in specific image regions). Use anomaly detection algorithms (isolation forest, LOF, one-class SVM) to flag statistical outliers in the training data.

*Data collection security*: Use cryptographic hashing (SHA-256) to record the integrity of training datasets immediately after collection. Verify hashes before every training run to detect any modification. Restrict write access to training data storage — only approved automated pipeline components should be able to modify training data. For web-scraped data, maintain the URLs from which each example was sourced and re-verify that the content has not changed.

*Label validation*: For crowdsourced labels, use multiple annotators per example and measure inter-annotator agreement. Low agreement on specific examples might indicate they were intentionally labeled incorrectly. Use "gold standard" examples with known-correct labels to measure each annotator's accuracy and flag annotators with suspicious error patterns (e.g., consistently mislabeling a specific class).

**Robust training algorithms:**

*SEVER (Diakonikolas et al., 2019)*: A certified robust training algorithm that detects and removes poisoned examples based on gradient analysis. The key insight is that poisoned examples in backdoor attacks tend to produce outlier gradients — their gradient vectors are significantly different from clean examples' gradients. SEVER computes the SVD of the gradient matrix and removes examples with large projections onto the top singular vectors.

*Deep k-NN defense*: During training, use k-nearest-neighbor voting in the feature space of intermediate layers to validate labels. If an example's label disagrees with the labels of its nearest neighbors in feature space, it might be mislabeled. Flag or downweight such examples.

*Data sanitization*: Apply aggressive augmentation during training (random cropping, rotation, color jitter, cutout) — augmentations that destroy visible trigger patterns while preserving meaningful content. This is an imperfect defense but reduces the effectiveness of visible trigger attacks like BadNets.

**Post-training backdoor detection:**

*Neural Cleanse (Wang et al., 2019)*: After training, check whether any class has an anomalously small "trigger" — the minimum perturbation needed to cause any input to be classified as that class. Clean classes require large perturbations; backdoored classes require tiny triggers. The L1 norm of the computed trigger is an anomaly score. A class whose trigger norm is more than 2 standard deviations below the mean across all classes is flagged as potentially backdoored.

*STRIP (Gao et al., 2019)*: At inference time, detect backdoored inputs by superimposing random clean images onto the test input. For a clean input, superimposing other images significantly changes the prediction (high entropy). For a backdoored input with a strong trigger, the trigger dominates even under superimposition, and the prediction remains stable (low entropy). This entropy difference is the detection signal.

*Activation clustering (Chen et al., 2019)*: Cluster the internal activations of the neural network's hidden layers for all training examples. Backdoor attacks often cause poisoned examples to form distinct clusters in activation space — they activate unusual neuron combinations. Identifying and inspecting clusters that are small, isolated, and all share the same label reveals potential poisoned subsets.

**Provenance and supply chain controls:**

Only use pretrained models from verified, reputable sources (official organization accounts on model hubs, not user-uploaded models). Download models over HTTPS and verify against published checksums. For high-security applications, train models from scratch on clean, verified data rather than fine-tuning downloaded pretrained models. Implement a model approval process: any new model must pass automated backdoor detection, statistical validation, and security review before being approved for production deployment.

---

### Question 10: What is the adaptive attack problem and why does it matter for evaluating defenses?

**Complete Answer:**

The adaptive attack problem is the central challenge in adversarial ML defense evaluation. An adaptive attack is one where the attacker knows the exact defense being used and designs their attack to specifically bypass that defense. Evaluating defenses against adaptive attacks is the correct threat model — in practice, sophisticated adversaries will study deployed systems and design attacks accordingly. Defenses that appear robust against non-adaptive attacks but fail against adaptive attacks provide false security.

The problem became clear after ICLR 2018, when Athalye, Carlini, and Wagner systematically attacked seven defenses that had been presented at that conference. All seven were broken by adaptive attacks, despite appearing robust against standard (non-adaptive) attacks. The defenders had evaluated their methods against generic adversarial attacks but had not anticipated attacks designed specifically to defeat their defense mechanism.

**Why non-adaptive evaluation is misleading:**

Consider a defense that preprocesses inputs by applying JPEG compression before classification. Against a standard PGD attack that does not account for JPEG compression: the JPEG destroys the adversarial perturbation, the attack fails, and the defense appears to provide strong robustness (say, reducing attack success from 90% to 10%). But against an adaptive attack: the attacker includes JPEG compression in their optimization loop (using a differentiable JPEG approximation or Expectation over Transformations). Now the crafted adversarial examples survive JPEG compression and still fool the classifier. Attack success returns to 85-90%. The defense was not really providing robustness — it was just preventing the attacker from finding effective attacks using the specific optimizer that did not account for JPEG.

**Three classes of defenses that fail adaptively:**

*Gradient obfuscation*: Defenses that make gradients non-differentiable, NaN, or zero (e.g., through non-differentiable preprocessing, randomization, or architectures with saturating activations). Non-adaptive attacks fail because they cannot compute useful gradients. Adaptive attacks: use substitute gradients, smoothed approximations, or zeroth-order optimization that does not require gradients.

*Stochastic preprocessing*: Defenses that apply random transformations to inputs (random resizing, random noise injection, random dropout). Non-adaptive attacks see a consistent interface; random transformations destroy the adversarial perturbation stochastically. Adaptive attacks: use Expectation over Transformations — average the gradient over many random transformation samples, producing a gradient that accounts for the expected effect of the transformation.

*Hidden or complex preprocessing*: Defenses that use complex pipelines that are difficult to differentiate through (e.g., denoising autoencoders with many layers, reconstruction-based defenses). Non-adaptive attacks cannot propagate gradients through the preprocessing. Adaptive attacks: use the Backward Pass Differentiable Approximation (BPDA) — substitute the backward pass of the non-differentiable component with a differentiable approximation (e.g., use the identity function as the backward pass of a denoiser, since the denoiser should approximately preserve the input).

**Carlini et al.'s evaluation checklist (2019):**

To avoid the evaluation problem, Carlini et al. propose a checklist for valid robustness evaluation:
1. Evaluate against the strongest known attacks, including adaptive attacks tailored to your defense.
2. If an attack fails to find adversarial examples, provide an explanation for why — not just empirical evidence that attacks did not work.
3. Use multiple attacks (PGD, C&W, AutoAttack) and report worst-case performance.
4. Consider that if your defense is novel, you may have introduced gradient obfuscation inadvertently — specifically check whether gradients are informative.
5. Certified defenses are fundamentally different: their guarantees hold by construction and do not require adaptive attack evaluation (though verifying the implementation is correct still matters).

**The right standard for defense evaluation:**

The community has largely converged on AutoAttack (Croce & Hein, 2020) as the standard evaluation framework. AutoAttack is an ensemble of four attacks: APGD-CE (adaptive PGD with cross-entropy loss), APGD-DLR (adaptive PGD with a different loss function), FAB (minimum-norm attack), and Square Attack (a black-box query-based attack). Using all four simultaneously is much harder to fool than any single attack, and the RobustBench leaderboard evaluates all models with AutoAttack to provide standardized, comparable robustness measurements.

The adaptive attack problem also motivates the push for certified defenses. A certified defense does not need to be evaluated against adaptive attacks because its guarantee is mathematical — the certificate holds for *all* perturbations within the radius, not just the ones we tried. This is the ultimate answer to the adaptive attack problem, though current certified defenses have limitations in certified radius and accuracy that prevent them from being universal solutions.

---

## Summary and Key Takeaways

Adversarial machine learning represents one of the most challenging frontiers in both security and machine learning research. The field has moved rapidly from academic curiosity to real-world concern, with attacks demonstrated against autonomous vehicles, face recognition systems, medical AI, and language models.

```
KEY THEMES SUMMARY
===================

1. ML MODELS ARE ATTACK SURFACES
   - Decision boundaries exploitable via gradients
   - Training data is a supply chain vulnerability
   - Deployed models leak private information

2. ATTACKS ARE DIVERSE AND REAL
   - FGSM/PGD/C&W: gradient-based digital attacks
   - Physical patches: work in real world, robust to printing
   - Data poisoning: corrupt training upstream
   - Backdoors: embedded hidden behaviors, hard to detect
   - Model extraction: steal IP via API queries
   - Membership inference: GDPR implications

3. DEFENSES ARE IMPERFECT
   - Adversarial training: best empirical defense, has accuracy cost
   - Certified smoothing: provable but small radii
   - Preprocessing: broken by adaptive attacks
   - Detection: evadable by adaptive adversaries
   - Defense in depth: raises the bar even if no single layer is perfect

4. EVALUATION MATTERS ENORMOUSLY
   - Non-adaptive evaluation gives false confidence
   - Adaptive attacks break most single defenses
   - RobustBench AutoAttack is the current standard
   - Certified defenses offer genuine guarantees

5. PRACTICAL SECURITY POSTURE
   - Supply chain: verify model/data provenance
   - Expose: adversarially train anything with an API
   - Monitor: watch for distribution shift and anomalous queries
   - Test: automated adversarial testing in CI/CD
   - Comply: EU AI Act, NIST AI RMF, ISO/IEC 27090
```

### Recommended Papers and Resources

**Foundational Papers:**
- Goodfellow et al. (2014) — "Explaining and Harnessing Adversarial Examples" — introduces FGSM and linearity hypothesis
- Szegedy et al. (2013) — "Intriguing Properties of Neural Networks" — first adversarial examples paper
- Madry et al. (2018) — "Towards Deep Learning Models Resistant to Adversarial Attacks" — PGD and robust optimization framework
- Carlini & Wagner (2017) — "Evaluating Neural Network Robustness" — C&W attack
- Gu et al. (2017) — "BadNets: Identifying Vulnerabilities in the Machine Learning Model Supply Chain" — backdoor attacks
- Shokri et al. (2017) — "Membership Inference Attacks Against Machine Learning Models" — membership inference

**Defenses:**
- Cohen et al. (2019) — "Certified Adversarial Robustness via Randomized Smoothing"
- Zhang et al. (2019) — "Theoretically Principled Trade-off between Robustness and Accuracy" (TRADES)
- Wang et al. (2019) — "Neural Cleanse: Identifying and Mitigating Backdoor Attacks in Neural Networks"

**Critical Evaluation:**
- Athalye et al. (2018) — "Obfuscated Gradients Give a False Sense of Security: Circumventing Defenses to Adversarial Examples"
- Carlini et al. (2019) — "On Evaluating Adversarial Robustness"
- Croce & Hein (2020) — "Reliable Evaluation of Adversarial Robustness with an Ensemble of Diverse Parameter-free Attacks" (AutoAttack)

**Toolkits:**
- Adversarial Robustness Toolbox (ART) — IBM Research: comprehensive attack and defense library
- Foolbox — ETH Zurich: Python library for adversarial attacks
- torchattacks — PyTorch attack implementations
- CleverHans — Google Brain: adversarial examples library
- RobustBench — standardized robustness evaluation leaderboard

---

*End of Chapter 23: Adversarial Machine Learning*

*Next Chapter: Chapter 24 — Privacy-Preserving Machine Learning (Differential Privacy, Federated Learning, Homomorphic Encryption)*

---

> **Author's note:** This field evolves extremely rapidly. Papers cited here were groundbreaking at time of writing but the state of the art moves forward continuously. Always check RobustBench, arXiv cs.CR and cs.LG sections, and proceedings of IEEE S&P, CCS, USENIX Security, NDSS, NeurIPS, ICML, and ICLR for the latest developments.

