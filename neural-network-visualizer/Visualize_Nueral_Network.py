import matplotlib.pyplot as plt

# Simple network layout
layers = [2, 3, 1]

def draw_network(layers):
    fig, ax = plt.subplots()
    
    for i, layer_size in enumerate(layers):
        for j in range(layer_size):
            ax.scatter(i, j, s=500)

            if i > 0:
                for k in range(layers[i-1]):
                    ax.plot([i-1, i], [k, j], 'k-')

    ax.set_title("Simple Neural Network Visualization")
    ax.axis('off')
    plt.show()

draw_network(layers)